package injection_test

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"testing"

	"cloakline/internal/api"
	"cloakline/internal/stage/dlptier1"
	"cloakline/internal/stage/extracttext"
	"cloakline/internal/stage/injection"
	"cloakline/internal/vault/session"
)

const madeUpSSN = "123-45-6789"

// setup returns a request that has been through text extraction, a DLP stage
// that redacts, and an injection stage with a rule that matches only the
// unredacted number, so the score shows which text was read.
func setup(t *testing.T) (*api.Request, api.SignalBus, api.Stage, api.Stage) {
	t.Helper()
	req := &api.Request{
		Session: "s1",
		Messages: []api.Message{{Role: api.RoleUser, Parts: []api.Content{{
			Modality: api.ModText,
			Bytes:    []byte("my number is " + madeUpSSN),
		}}}},
	}
	vault := session.New()
	if err := vault.Begin(context.Background(), req.Session); err != nil {
		t.Fatal(err)
	}
	bus := api.NewMapBus()
	if err := extracttext.New().Run(context.Background(), req, bus); err != nil {
		t.Fatal(err)
	}
	inj := injection.New(injection.Config{
		Threshold: 100,
		Extra:     []injection.Rule{{ID: "test.number", Weight: 7, Regex: regexp.MustCompile(madeUpSSN)}},
	})
	return req, bus, dlptier1.New(vault, dlptier1.ActionMap{Default: api.DLPActionRedact}), inj
}

func check(t *testing.T, req *api.Request, bus api.SignalBus) {
	t.Helper()
	if score, _ := bus.Get(injection.SignalScore); score != 7 {
		t.Fatalf("score = %v, want 7: it must be based on the original text", score)
	}
	if out := string(req.Messages[0].Parts[0].Bytes); strings.Contains(out, madeUpSSN) {
		t.Fatalf("outgoing text is not redacted: %q", out)
	}
}

// Redaction finishing first must not change what gets scored.
func TestScoreUsesOriginalTextAfterRedaction(t *testing.T) {
	req, bus, dlp, inj := setup(t)
	for _, s := range []api.Stage{dlp, inj} {
		if err := s.Run(context.Background(), req, bus); err != nil {
			t.Fatal(err)
		}
	}
	check(t, req, bus)
}

// The engine runs the two stages at the same time. Run with -race.
func TestRedactionAndScoringRunTogether(t *testing.T) {
	for i := 0; i < 200; i++ {
		req, bus, dlp, inj := setup(t)
		var wg sync.WaitGroup
		for _, s := range []api.Stage{dlp, inj} {
			wg.Add(1)
			go func(s api.Stage) {
				defer wg.Done()
				if err := s.Run(context.Background(), req, bus); err != nil {
					t.Error(err)
				}
			}(s)
		}
		wg.Wait()
		check(t, req, bus)
	}
}
