package httpclient

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cloakline/internal/api"
)

type redirecting struct {
	to   string
	seen []string
}

func (f *redirecting) RoundTrip(r *http.Request) (*http.Response, error) {
	f.seen = append(f.seen, r.URL.String())
	res := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}
	if len(f.seen) == 1 {
		res.StatusCode = http.StatusTemporaryRedirect
		res.Header.Set("Location", f.to)
	}
	return res, nil
}

func TestRedirectMayNotChangeSchemeOrHost(t *testing.T) {
	for name, tc := range map[string]struct{ from, to string }{
		"https to http, same host": {"https://api.example.com/a", "http://api.example.com/a"},
		"http to https, same host": {"http://api.example.com/a", "https://api.example.com/a"},
		"other host":               {"https://api.example.com/a", "https://evil.example.com/a"},
		"other port":               {"https://api.example.com/a", "https://api.example.com:8443/a"},
	} {
		c := New(StrictPolicy("api.example.com"))
		f := &redirecting{to: tc.to}
		c.Transport = f // keep CheckRedirect, record instead of dialing
		req, _ := http.NewRequest(http.MethodPost, tc.from, strings.NewReader("prompt"))
		req.Header.Set("Authorization", "Bearer made-up")
		req.Header.Set("x-api-key", "made-up")
		resp, err := c.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		if !errors.Is(err, api.ErrSSRFBlocked) {
			t.Errorf("%s: err = %v, want it blocked", name, err)
		}
		if len(f.seen) != 1 {
			t.Errorf("%s: requests sent %v", name, f.seen)
		}
	}
}

func TestSameHostHTTPSRedirectStillWorks(t *testing.T) {
	var gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusTemporaryRedirect)
			return
		}
		gotAuth = r.Header.Get("Authorization")
	}))
	defer srv.Close()
	c := New(StrictPolicy())
	c.Transport = srv.Client().Transport // trusts the test certificate
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/a", strings.NewReader("prompt"))
	req.Header.Set("Authorization", "Bearer made-up")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || gotAuth != "Bearer made-up" {
		t.Fatalf("status %d auth %q", resp.StatusCode, gotAuth)
	}
}
