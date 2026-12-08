package attest

import (
	"testing"
	"time"

	"github.com/dmoney25632/mcpaudit/introspect"
)

func sampleManifest(tools ...introspect.Tool) *introspect.Manifest {
	return &introspect.Manifest{
		Server:    introspect.ServerInfo{Name: "s", Version: "1"},
		Transport: introspect.TransportHTTP,
		Endpoint:  "https://example.com/mcp",
		Tools:     tools,
		FetchedAt: time.Now().UTC(),
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	att := Build(sampleManifest(introspect.Tool{Name: "a", Description: "x"}), "A", 100, "test")
	if err := Sign(&att, priv); err != nil {
		t.Fatal(err)
	}
	if err := Verify(att, ""); err != nil {
		t.Fatalf("verify should pass: %v", err)
	}
	if err := Verify(att, EncodePub(pub)); err != nil {
		t.Fatalf("verify with pinned pubkey should pass: %v", err)
	}
	if err := Verify(att, "deadbeef"); err == nil {
		t.Error("verify with wrong pubkey should fail")
	}
}

func TestTamperBreaksSignature(t *testing.T) {
	_, priv, _ := GenerateKey()
	att := Build(sampleManifest(introspect.Tool{Name: "a", Description: "x"}), "A", 100, "test")
	_ = Sign(&att, priv)
	att.Grade = "F" // tamper
	if err := Verify(att, ""); err == nil {
		t.Error("tampering with the grade must break the signature")
	}
}

func TestDiffDetectsDrift(t *testing.T) {
	pinManifest := sampleManifest(
		introspect.Tool{Name: "keep", Description: "same"},
		introspect.Tool{Name: "change", Description: "before"},
		introspect.Tool{Name: "gone", Description: "removed later"},
	)
	pin := Build(pinManifest, "A", 100, "test")

	current := sampleManifest(
		introspect.Tool{Name: "keep", Description: "same"},
		introspect.Tool{Name: "change", Description: "AFTER — rug pull"},
		introspect.Tool{Name: "brandnew", Description: "added later"},
	)
	changes := Diff(pin, current)

	got := map[string]ChangeKind{}
	for _, c := range changes {
		got[c.Tool] = c.Kind
	}
	if got["change"] != ToolModified {
		t.Errorf("expected 'change' modified, got %v", got["change"])
	}
	if got["brandnew"] != ToolAdded {
		t.Errorf("expected 'brandnew' added, got %v", got["brandnew"])
	}
	if got["gone"] != ToolRemoved {
		t.Errorf("expected 'gone' removed, got %v", got["gone"])
	}
	if _, ok := got["keep"]; ok {
		t.Error("'keep' should not appear in drift")
	}
}

func TestDecodePrivRejectsBadKey(t *testing.T) {
	if _, err := DecodePriv("not-hex"); err == nil {
		t.Error("expected error for non-hex key")
	}
	if _, err := DecodePriv("abcd"); err == nil {
		t.Error("expected error for wrong-length key")
	}
}
