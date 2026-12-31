package main

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClientDoesNotFollowRedirectToAnotherHost(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer gateway.Close()

	c := newClient(&clientConfig{Gateway: gateway.URL, APIKey: "made-up"})
	if err := c.getJSON("/x", nil); err == nil {
		t.Error("GET through a redirect succeeded")
	}
	if err := c.postJSON("/x", map[string]string{"a": "b"}, nil); err == nil {
		t.Error("POST through a redirect succeeded")
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the other host received %d requests", n)
	}
}
