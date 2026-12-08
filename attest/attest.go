// Package attest turns a scanned manifest into a signable, pinnable attestation:
// a canonical hash of every tool plus a rolled-up manifest digest, optionally
// signed with ed25519. Re-scanning later and diffing against a pinned
// attestation is how mcpaudit detects a "rug pull" — a server that changed its
// tools after you approved it (a Trust-On-First-Use violation).
package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/dmoney25632/mcpaudit/introspect"
)

// ToolHash is the pinned fingerprint of one tool.
type ToolHash struct {
	Name string `json:"name"`
	Hash string `json:"hash"` // sha256 hex of the canonical tool
}

// Attestation is the portable, signable record of what was reviewed.
type Attestation struct {
	Schema         string                `json:"schema"` // "mcpaudit/attestation/v1"
	Server         introspect.ServerInfo `json:"server"`
	Transport      introspect.Transport  `json:"transport"`
	Endpoint       string                `json:"endpoint"`
	ScannedAt      time.Time             `json:"scanned_at"`
	ScannerVersion string                `json:"scanner_version"`
	Tools          []ToolHash            `json:"tools"`
	ManifestDigest string                `json:"manifest_digest"`
	Grade          string                `json:"grade"`
	Score          int                   `json:"score"`
	PublicKey      string                `json:"public_key,omitempty"` // ed25519, hex
	Signature      string                `json:"signature,omitempty"`  // hex
}

// canonicalTool produces the deterministic byte form a tool is hashed from.
// json.Marshal sorts map keys, so the schema encoding is stable.
func canonicalTool(t introspect.Tool) []byte {
	schema, _ := json.Marshal(t.InputSchema)
	return []byte(t.Name + "\n" + t.Description + "\n" + string(schema))
}

func toolHash(t introspect.Tool) string {
	sum := sha256.Sum256(canonicalTool(t))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Build creates an unsigned attestation from a manifest and its grade/score.
func Build(m *introspect.Manifest, grade string, score int, scannerVersion string) Attestation {
	tools := make([]ToolHash, 0, len(m.Tools))
	for _, t := range m.Tools {
		tools = append(tools, ToolHash{Name: t.Name, Hash: toolHash(t)})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })

	h := sha256.New()
	for _, t := range tools {
		h.Write([]byte(t.Name))
		h.Write([]byte{0})
		h.Write([]byte(t.Hash))
		h.Write([]byte{'\n'})
	}
	digest := "sha256:" + hex.EncodeToString(h.Sum(nil))

	return Attestation{
		Schema:         "mcpaudit/attestation/v1",
		Server:         m.Server,
		Transport:      m.Transport,
		Endpoint:       m.Endpoint,
		ScannedAt:      m.FetchedAt,
		ScannerVersion: scannerVersion,
		Tools:          tools,
		ManifestDigest: digest,
		Grade:          grade,
		Score:          score,
	}
}

// signingBytes is the canonical payload a signature covers: the attestation with
// PublicKey and Signature cleared.
func signingBytes(a Attestation) ([]byte, error) {
	a.PublicKey = ""
	a.Signature = ""
	return json.Marshal(a)
}

// Sign signs the attestation in place with an ed25519 private key.
func Sign(a *Attestation, priv ed25519.PrivateKey) error {
	msg, err := signingBytes(*a)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, msg)
	a.Signature = hex.EncodeToString(sig)
	a.PublicKey = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	return nil
}

// Verify checks the signature. If expectPubHex is non-empty, the attestation's
// embedded key must equal it (pin the signer). Returns nil on success.
func Verify(a Attestation, expectPubHex string) error {
	if a.Signature == "" || a.PublicKey == "" {
		return fmt.Errorf("attestation is not signed")
	}
	if expectPubHex != "" && a.PublicKey != expectPubHex {
		return fmt.Errorf("signer key mismatch: attestation signed by %s, expected %s", a.PublicKey, expectPubHex)
	}
	pub, err := hex.DecodeString(a.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key")
	}
	sig, err := hex.DecodeString(a.Signature)
	if err != nil {
		return fmt.Errorf("invalid signature encoding")
	}
	msg, err := signingBytes(a)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return fmt.Errorf("signature does not verify")
	}
	return nil
}

// ChangeKind classifies a drift entry.
type ChangeKind string

const (
	ToolAdded    ChangeKind = "added"
	ToolRemoved  ChangeKind = "removed"
	ToolModified ChangeKind = "modified"
)

// Change is one drift between a pinned attestation and a fresh manifest.
type Change struct {
	Kind ChangeKind `json:"kind"`
	Tool string     `json:"tool"`
	Note string     `json:"note,omitempty"`
}

// Diff compares a pinned attestation against a freshly fetched manifest and
// returns the drift. An empty result means the server is unchanged since pinning.
func Diff(pinned Attestation, current *introspect.Manifest) []Change {
	pin := map[string]string{}
	for _, t := range pinned.Tools {
		pin[t.Name] = t.Hash
	}
	cur := map[string]string{}
	for _, t := range current.Tools {
		cur[t.Name] = toolHash(t)
	}

	var changes []Change
	for name, h := range cur {
		old, ok := pin[name]
		if !ok {
			changes = append(changes, Change{Kind: ToolAdded, Tool: name, Note: "tool not present when pinned"})
		} else if old != h {
			changes = append(changes, Change{Kind: ToolModified, Tool: name, Note: "name/description/schema changed since pinning"})
		}
	}
	for name := range pin {
		if _, ok := cur[name]; !ok {
			changes = append(changes, Change{Kind: ToolRemoved, Tool: name, Note: "tool present when pinned, now gone"})
		}
	}
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Kind != changes[j].Kind {
			return changes[i].Kind < changes[j].Kind
		}
		return changes[i].Tool < changes[j].Tool
	})
	return changes
}

// GenerateKey returns a fresh ed25519 keypair.
func GenerateKey() (pub ed25519.PublicKey, priv ed25519.PrivateKey, err error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePriv / EncodePub render keys as hex for on-disk storage.
func EncodePriv(priv ed25519.PrivateKey) string { return hex.EncodeToString(priv) }
func EncodePub(pub ed25519.PublicKey) string     { return hex.EncodeToString(pub) }

// DecodePriv parses a hex-encoded ed25519 private key.
func DecodePriv(s string) (ed25519.PrivateKey, error) {
	b, err := hex.DecodeString(trimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(b))
	}
	return ed25519.PrivateKey(b), nil
}

func trimSpace(s string) string {
	// local trim to avoid importing strings for one call
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\n' || s[start] == '\r' || s[start] == '\t') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\n' || s[end-1] == '\r' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}
