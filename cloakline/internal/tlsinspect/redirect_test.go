package tlsinspect

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cloakline/internal/obs/log"
)

// redirecting answers the first request with a redirect and records every
// request it is asked to send.
type redirecting struct {
	to   string
	seen []string
}

func (f *redirecting) RoundTrip(r *http.Request) (*http.Response, error) {
	f.seen = append(f.seen, r.URL.String()+" key="+r.Header.Get("x-api-key"))
	res := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}
	if len(f.seen) == 1 {
		res.StatusCode = http.StatusTemporaryRedirect
		res.Header.Set("Location", f.to)
	}
	return res, nil
}

// Both forwarding clients carry the caller's provider key. A redirect to
// another scheme or host is handed back to the caller instead of followed.
func TestForwardersDoNotCarryKeysAcrossRedirects(t *testing.T) {
	for _, tc := range []struct {
		name, to string
		follow   bool
	}{
		{"https to http, same host", "http://api.anthropic.com/v1/other", false},
		{"other host", "https://evil.example.com/v1/other", false},
		{"other port", "https://api.anthropic.com:8443/v1/other", false},
		{"same host over https", "https://api.anthropic.com/v1/other", true},
	} {
		for _, path := range []string{"/v1/messages", "/v1/models"} { // forward, passthrough
			t.Run(tc.name+" "+path, func(t *testing.T) {
				h := NewHandler(HandlerConfig{Logger: log.New(log.LevelError), DLPActions: fakeActionResolver{}, MaxBodyBytes: 1 << 20})
				f := &redirecting{to: tc.to}
				// Replace only the transport, so the redirect rule stays.
				h.forwardClient.Transport = f
				h.passthroughClient.Transport = f
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"messages":[]}`))
				req.Header.Set("x-api-key", "made-up")
				w := httptest.NewRecorder()
				h.Handle(w, req, "api.anthropic.com")
				if tc.follow {
					if len(f.seen) != 2 || w.Code != 200 {
						t.Fatalf("redirect not followed: status %d, requests %v", w.Code, f.seen)
					}
					return
				}
				if len(f.seen) != 1 {
					t.Fatalf("redirect was followed: %v", f.seen)
				}
				if w.Code != http.StatusTemporaryRedirect || w.Header().Get("Location") != tc.to {
					t.Fatalf("status %d location %q, want the redirect handed back", w.Code, w.Header().Get("Location"))
				}
			})
		}
	}
}
