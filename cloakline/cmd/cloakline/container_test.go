package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cloakline/internal/config"
)

func TestEnvOverrides(t *testing.T) {
	load := func(env map[string]string) *config.IR {
		ir, err := config.Load("../../configs")
		if err != nil {
			t.Fatal(err)
		}
		applyEnvOverrides(ir, func(k string) string { return env[k] })
		return ir
	}

	// Without the variables, the shipped defaults are untouched.
	ir := load(nil)
	if ir.AdminListen != "127.0.0.1:4001" || !ir.Inspect.Enabled {
		t.Fatalf("defaults changed: admin=%q inspect=%v", ir.AdminListen, ir.Inspect.Enabled)
	}
	ir = load(map[string]string{"CLOAKLINE_ADMIN_LISTEN": "0.0.0.0:4001", "CLOAKLINE_INSPECT": "off"})
	if ir.AdminListen != "0.0.0.0:4001" || ir.Inspect.Enabled {
		t.Fatalf("overrides ignored: admin=%q inspect=%v", ir.AdminListen, ir.Inspect.Enabled)
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			status = http.StatusNotFound
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	t.Setenv("ADMIN_HEALTHCHECK_ADDR", strings.TrimPrefix(srv.URL, "http://"))

	if err := runHealthcheck(); err != nil {
		t.Fatalf("healthy server: %v", err)
	}
	status = http.StatusServiceUnavailable
	if err := runHealthcheck(); err == nil {
		t.Fatal("unhealthy server passed")
	}
	srv.Close()
	if err := runHealthcheck(); err == nil {
		t.Fatal("closed server passed")
	}
}
