package export

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
)

const (
	testClientID = "test-client"
	testSecret   = "test-secret-value-7f3a"
)

// mockPlatform is a stand-in for a security platform: a token endpoint and a
// findings API on one loopback address. It is not modeled on any real product.
type mockPlatform struct {
	srv *httptest.Server

	mu          sync.Mutex
	tokens      map[string]bool
	issued      int
	expiresIn   int
	findings    []Event
	byKey       map[string]bool
	bodies      []string // every POST body received, accepted or not
	keys        []string // every Idempotency-Key received
	posts       int
	failPost    []failure // consumed one per POST
	failList    []failure
	down        bool
	tokenStatus int // non-zero: the token endpoint returns this
}

type failure struct {
	status     int
	retryAfter string
	storeFirst bool // accept the event, then lose the reply
}

func newMock(t *testing.T) *mockPlatform {
	t.Helper()
	m := &mockPlatform{tokens: map[string]bool{}, byKey: map[string]bool{}, expiresIn: 3600}
	m.srv = httptest.NewServer(m)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockPlatform) set(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

func (m *mockPlatform) stored() []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Event(nil), m.findings...)
}

func (m *mockPlatform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	defer m.mu.Unlock()

	if r.URL.Path == "/oauth/token" {
		id, secret, ok := r.BasicAuth()
		if m.tokenStatus != 0 {
			// A badly behaved server that echoes what it was sent.
			w.WriteHeader(m.tokenStatus)
			fmt.Fprintf(w, "bad request: %s %s %s", r.Header.Get("Authorization"), secret, body)
			return
		}
		if !ok || id != testClientID || secret != testSecret || string(body) != "grant_type=client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		m.issued++
		tok := fmt.Sprintf("mock-token-%d", m.issued)
		m.tokens[tok] = true
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": m.expiresIn})
		return
	}

	auth := r.Header.Get("Authorization")
	if len(auth) < 8 || !m.tokens[auth[7:]] {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/v1/findings" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if m.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	switch r.Method {
	case http.MethodPost:
		m.posts++
		key := r.Header.Get("Idempotency-Key")
		m.keys = append(m.keys, key)
		m.bodies = append(m.bodies, string(body))
		var f failure
		if len(m.failPost) > 0 {
			f, m.failPost = m.failPost[0], m.failPost[1:]
		}
		if f.status != 0 && !f.storeFirst {
			fail(w, f)
			return
		}
		var ev Event
		if key == "" || json.Unmarshal(body, &ev) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		duplicate := m.byKey[key]
		if !duplicate {
			m.byKey[key] = true
			m.findings = append(m.findings, ev)
		}
		switch {
		case f.status != 0:
			fail(w, f)
		case duplicate:
			w.WriteHeader(http.StatusConflict)
		default:
			w.WriteHeader(http.StatusCreated)
		}
	case http.MethodGet:
		if len(m.failList) > 0 {
			var f failure
			f, m.failList = m.failList[0], m.failList[1:]
			fail(w, f)
			return
		}
		size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
		if size <= 0 {
			size = 2
		}
		start, _ := strconv.Atoi(r.URL.Query().Get("page_token"))
		end := min(start+size, len(m.findings))
		next := ""
		if end < len(m.findings) {
			next = strconv.Itoa(end)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": m.findings[start:end], "next_page_token": next})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func fail(w http.ResponseWriter, f failure) {
	if f.retryAfter != "" {
		w.Header().Set("Retry-After", f.retryAfter)
	}
	w.WriteHeader(f.status)
}
