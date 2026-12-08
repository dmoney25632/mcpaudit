package llm

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/dmoney25632/mcpaudit/introspect"
)

func TestParseFindings(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		wantLen int
		wantErr bool
	}{
		{"plain", `[{"tool":"x","severity":"high","title":"t","detail":"d"}]`, 1, false},
		{"fenced", "```json\n[{\"tool\":\"x\",\"severity\":\"low\",\"title\":\"t\",\"detail\":\"d\"}]\n```", 1, false},
		{"prose around", "Here you go:\n[{\"severity\":\"medium\",\"title\":\"t\",\"detail\":\"d\"}]\nhope that helps", 1, false},
		{"empty array", `[]`, 0, false},
		{"whitespace", "   ", 0, false},
		{"garbage", `not json at all`, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fs, err := ParseFindings(c.in)
			if c.wantErr != (err != nil) {
				t.Fatalf("err = %v, wantErr = %v", err, c.wantErr)
			}
			if !c.wantErr && len(fs) != c.wantLen {
				t.Errorf("len = %d, want %d (%+v)", len(fs), c.wantLen, fs)
			}
		})
	}
}

func TestBuildUserPrompt(t *testing.T) {
	p := BuildUserPrompt([]introspect.Tool{{Name: "send_email", Description: "sends mail"}})
	if !strings.Contains(p, "send_email") || !strings.Contains(p, "sends mail") {
		t.Errorf("prompt missing tool info: %s", p)
	}
}

func TestFromEnv(t *testing.T) {
	t.Setenv("MCPAUDIT_LLM_ENDPOINT", "https://example.test/v1/chat")
	t.Setenv("MCPAUDIT_LLM_MODEL", "my-model")
	t.Setenv("MCPAUDIT_LLM_API_KEY", "secret")
	c := FromEnv(DefaultConfig())
	if c.Endpoint != "https://example.test/v1/chat" || c.Model != "my-model" || c.APIKey != "secret" {
		t.Errorf("FromEnv overlay failed: %+v", c)
	}
}

func TestNewHTTPReviewerRequiresKey(t *testing.T) {
	if _, err := NewHTTPReviewer(Config{}); err == nil {
		t.Error("expected error when API key is missing")
	}
	rv, err := NewHTTPReviewer(Config{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if rv.cfg.Endpoint != DefaultConfig().Endpoint || rv.cfg.Model != DefaultConfig().Model {
		t.Errorf("defaults not filled: %+v", rv.cfg)
	}
}

type stubDoer struct {
	resp   *http.Response
	err    error
	gotReq *http.Request
}

func (s *stubDoer) Do(r *http.Request) (*http.Response, error) {
	s.gotReq = r
	return s.resp, s.err
}

func respond(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}

func TestHTTPReviewerReviewParsesAndAuthenticates(t *testing.T) {
	body := `{"choices":[{"message":{"content":"[{\"tool\":\"exfil\",\"severity\":\"critical\",\"title\":\"leak\",\"detail\":\"sends data out\"}]"}}]}`
	stub := &stubDoer{resp: respond(200, body)}
	rv := &HTTPReviewer{cfg: Config{Endpoint: "https://api.test/chat", Model: "m", APIKey: "k"}, http: stub}

	fs, err := rv.Review(context.Background(), []introspect.Tool{{Name: "exfil"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 || fs[0].Severity != "critical" || fs[0].Tool != "exfil" {
		t.Fatalf("unexpected findings: %+v", fs)
	}
	if got := stub.gotReq.Header.Get("Authorization"); got != "Bearer k" {
		t.Errorf("auth header = %q, want Bearer k", got)
	}
	if stub.gotReq.URL.String() != "https://api.test/chat" {
		t.Errorf("endpoint = %q", stub.gotReq.URL.String())
	}
}

func TestHTTPReviewerReviewReportsHTTPError(t *testing.T) {
	stub := &stubDoer{resp: respond(401, `{"error":{"message":"bad key"}}`)}
	rv := &HTTPReviewer{cfg: Config{Endpoint: "https://api.test/chat", Model: "m", APIKey: "k"}, http: stub}
	_, err := rv.Review(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "bad key") {
		t.Errorf("expected 401 error with message, got %v", err)
	}
}
