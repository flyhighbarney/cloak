package export

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloakline/internal/audit"
	"cloakline/internal/obs/log"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testConfig(m *mockPlatform, dir string) Config {
	return Config{
		BaseURL: m.srv.URL, TokenURL: m.srv.URL + "/oauth/token",
		ClientID: testClientID, ClientSecret: testSecret, QueueDir: dir,
		BaseBackoff: time.Millisecond, MaxBackoff: 20 * time.Millisecond, MaxWait: 2 * time.Second,
	}
}

func testClient(t *testing.T, m *mockPlatform) *Client {
	t.Helper()
	c, err := NewClient(testConfig(m, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testExporter(t *testing.T, cfg Config) (*Exporter, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	x, err := New(cfg, log.NewWithWriter(logs, log.LevelDebug))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(x.Close)
	return x, logs
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func queued(t *testing.T, dir string) int {
	t.Helper()
	names, err := (&queue{dir: dir}).pending()
	if err != nil {
		t.Fatal(err)
	}
	return len(names)
}

func blocked(id string) audit.Entry {
	return audit.Entry{RequestID: id, Verdict: audit.VerdictBlockedDLP, DLPFindings: []string{"ssn"}}
}

const eventJSON = `{"class_uid":2004}`

// ---- mapping and privacy ----

func TestMapping(t *testing.T) {
	ts := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cases := []struct {
		verdict                       audit.Verdict
		action, disposition, severity int
	}{
		{audit.VerdictBlockedDLP, 2, 2, 4},
		{audit.VerdictBlockedPolicy, 2, 2, 4},
		{audit.VerdictRedacted, 4, 11, 3},
		{audit.VerdictWarned, 1, 15, 2},
		{audit.VerdictAllowed, 1, 15, 2},
		{audit.VerdictUpstreamError, 0, 27, 2},
	}
	for _, tc := range cases {
		ev := ToEvent(audit.Entry{Timestamp: ts, Verdict: tc.verdict, InjectionScore: 40}, "u1")
		if ev.ActionID != tc.action || ev.DispositionID != tc.disposition || ev.SeverityID != tc.severity {
			t.Errorf("%s: got action=%d disposition=%d severity=%d", tc.verdict, ev.ActionID, ev.DispositionID, ev.SeverityID)
		}
		if ev.ClassUID != 2004 || ev.CategoryUID != 2 || ev.TypeUID != 200401 || ev.ActivityID != 1 {
			t.Errorf("%s: wrong OCSF class fields: %+v", tc.verdict, ev)
		}
		if ev.Time != ts.UnixMilli() || ev.FindingInfo.UID != "u1" || ev.FindingInfo.Title == "" || ev.RiskScore != 40 {
			t.Errorf("%s: wrong fields: %+v", tc.verdict, ev)
		}
	}
}

func TestReportable(t *testing.T) {
	for _, v := range []audit.Verdict{audit.VerdictAllowed, audit.VerdictAuthFailed, audit.VerdictUpstreamError, audit.VerdictError} {
		if Reportable(audit.Entry{Verdict: v}) {
			t.Errorf("%s without a score should not be exported", v)
		}
	}
	for _, v := range []audit.Verdict{audit.VerdictBlockedDLP, audit.VerdictBlockedPolicy, audit.VerdictRedacted, audit.VerdictWarned} {
		if !Reportable(audit.Entry{Verdict: v}) {
			t.Errorf("%s should be exported", v)
		}
	}
	if !Reportable(audit.Entry{Verdict: audit.VerdictAllowed, InjectionScore: 1}) {
		t.Error("an injection score should be exported")
	}
}

// Made-up values only. They are assembled at run time so that no
// secret-shaped literal is committed.
func sensitiveValues() []string {
	return []string{
		"078-05-1120",
		"078051120",
		"4111111111111111",
		"4111-1111-1111-1111",
		"jane.doe@example.com",
		"415-555-0100",
		"sk-" + strings.Repeat("Ab1", 8),
		"AKIA" + strings.Repeat("Q7", 8),
		"ghp_" + strings.Repeat("a1", 12),
	}
}

// Sensitive values planted in every text field must never reach the platform.
func TestNoSensitiveDataLeaves(t *testing.T) {
	m := newMock(t)
	x, logs := testExporter(t, testConfig(m, t.TempDir()))
	rec := audit.New(10)
	rec.SetSink(x.Record)

	var sent int
	for _, secret := range sensitiveValues() {
		for _, v := range []string{secret, "model-" + secret, "m_" + secret, "x" + secret, "/v1/" + secret, "the value is " + secret} {
			rec.Record(audit.Entry{
				RequestID: v, TenantID: v, KeyID: v, Endpoint: v, Mode: v, Upstream: v, Model: v,
				Verdict: audit.VerdictRedacted, DLPFindings: []string{v}, InjectionRules: []string{v},
				Error: "upstream said: " + v,
			})
			sent++
			// The intake buffer is bounded, so pace the test.
			waitFor(t, "delivery", func() bool { return len(m.stored()) == sent })
		}
	}
	m.mu.Lock()
	all := strings.Join(m.bodies, "\n")
	m.mu.Unlock()
	for _, secret := range sensitiveValues() {
		// Also catch a value that survives with only its prefix changed.
		if strings.Contains(all, secret) {
			t.Errorf("sensitive value reached the platform: kind of %q", secret[:3])
		}
		if strings.Contains(logs.String(), secret) {
			t.Errorf("sensitive value reached the logs: kind of %q", secret[:3])
		}
	}
	if strings.Contains(all, "upstream said") {
		t.Error("Entry.Error was exported")
	}
}

func TestOrdinaryValuesSurvive(t *testing.T) {
	for _, v := range []string{
		"gpt-4o-mini", "claude-sonnet-4-20250514", "claude-3-5-haiku-20241022", "gpt-4o-2024-08-06",
		"llama3.1:8b", "/v1/chat/completions", "/v1/messages", "api.openai.com", "tenant-alpha",
		"override.ignore_previous", "credit_card", "9f86d081884c7d659a2feaa0c55ad015",
	} {
		if got := safe(v); got != v {
			t.Errorf("safe(%q) = %q", v, got)
		}
	}
}

// Engine request IDs are 32 random hex characters and must not be filtered.
func TestRandomRequestIDsSurvive(t *testing.T) {
	for i := 0; i < 2000; i++ {
		id, err := newUID()
		if err != nil {
			t.Fatal(err)
		}
		if safe(id) != id {
			t.Fatalf("random id %q was removed", id)
		}
	}
}

// ---- OAuth ----

func TestTokenIsReusedAndRefreshedBeforeExpiry(t *testing.T) {
	m := newMock(t)
	m.set(func() { m.expiresIn = 600 })
	c := testClient(t, m)
	now := time.Now()
	c.now = func() time.Time { return now }

	send := func(key string) {
		t.Helper()
		if err := c.Send(context.Background(), key, []byte(eventJSON)); err != nil {
			t.Fatal(err)
		}
	}
	send("a")
	now = now.Add(8 * time.Minute) // before the refresh point (9 min)
	send("b")
	if m.issued != 1 {
		t.Fatalf("token fetched %d times, want 1", m.issued)
	}
	now = now.Add(90 * time.Second) // 9.5 min: still valid, but inside the margin
	send("c")
	if m.issued != 2 {
		t.Fatalf("token fetched %d times, want 2", m.issued)
	}
	if m.posts != 3 {
		t.Fatalf("posts = %d, want 3 (no 401 round trip)", m.posts)
	}
}

func TestTokenRefreshedAfter401(t *testing.T) {
	m := newMock(t)
	c := testClient(t, m)
	if err := c.Send(context.Background(), "a", []byte(eventJSON)); err != nil {
		t.Fatal(err)
	}
	m.set(func() { m.tokens = map[string]bool{} }) // platform revokes the token
	if err := c.Send(context.Background(), "b", []byte(eventJSON)); err != nil {
		t.Fatal(err)
	}
	if m.issued != 2 || len(m.stored()) != 2 {
		t.Fatalf("issued=%d stored=%d", m.issued, len(m.stored()))
	}
}

func TestRepeated401GivesUpAfterOneRefresh(t *testing.T) {
	var tokens, posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			tokens.Add(1)
			fmt.Fprint(w, `{"access_token":"t","expires_in":3600}`)
			return
		}
		posts.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	c, err := NewClient(Config{BaseURL: srv.URL, TokenURL: srv.URL + "/oauth/token", ClientID: "a", ClientSecret: "b", QueueDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Send(context.Background(), "a", []byte(eventJSON)); err == nil || permanent(err) {
		t.Fatalf("want a retryable error, got %v", err)
	}
	if tokens.Load() != 2 || posts.Load() != 2 {
		t.Fatalf("tokens=%d posts=%d, want 2 and 2", tokens.Load(), posts.Load())
	}
}

// ---- the token stays on the configured host ----

func TestRedirectsAreNotFollowed(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer other.Close()

	for _, status := range []int{301, 302, 307, 308} {
		m := newMock(t)
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+r.URL.Path, status)
		}))

		cfg := testConfig(m, t.TempDir())
		cfg.BaseURL = redirector.URL // API redirects; token endpoint is fine
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Send(context.Background(), "a", []byte(eventJSON)); err == nil {
			t.Errorf("%d: send through a redirect succeeded", status)
		}
		if _, err := c.List(context.Background(), 10); err == nil {
			t.Errorf("%d: list through a redirect succeeded", status)
		}

		cfg = testConfig(m, t.TempDir())
		cfg.TokenURL = redirector.URL + "/oauth/token" // client secret must not follow
		c, err = NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Send(context.Background(), "a", []byte(eventJSON)); err == nil {
			t.Errorf("%d: token through a redirect succeeded", status)
		}
		redirector.Close()
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the other host received %d requests", n)
	}
}

func TestConfigRules(t *testing.T) {
	good := Config{BaseURL: "https://siem.example.com/api/", TokenURL: "https://login.example.com/token", ClientID: "a", ClientSecret: "b", QueueDir: "q"}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	if good.BaseURL != "https://siem.example.com/api" {
		t.Errorf("trailing slash not trimmed: %s", good.BaseURL)
	}
	for _, bad := range []string{
		"http://siem.example.com", "ftp://siem.example.com", "siem.example.com", "",
		"https://user:pw-should-not-echo@siem.example.com", "https://siem.example.com/?k=pw-should-not-echo",
	} {
		cfg := good
		cfg.BaseURL = bad
		err := cfg.validate()
		if err == nil {
			t.Errorf("BaseURL %q was accepted", bad)
		} else if strings.Contains(err.Error(), "pw-should-not-echo") {
			t.Error("error message repeats the credential")
		}
		cfg = good
		cfg.TokenURL = bad
		if cfg.validate() == nil {
			t.Errorf("TokenURL %q was accepted", bad)
		}
	}
	cfg := good
	cfg.ClientSecret = ""
	if cfg.validate() == nil {
		t.Error("empty secret was accepted")
	}
}

func TestFromEnv(t *testing.T) {
	t.Setenv(EnvURL, "")
	if _, on, err := FromEnv(); on || err != nil {
		t.Fatalf("unset URL: on=%v err=%v", on, err)
	}
	t.Setenv(EnvURL, "https://siem.example.com")
	t.Setenv(EnvTokenURL, "https://siem.example.com/token")
	t.Setenv(EnvClientID, "id")
	t.Setenv(EnvClientSecret, "")
	if _, on, err := FromEnv(); on || err == nil {
		t.Fatalf("missing secret: on=%v err=%v", on, err)
	}
	t.Setenv(EnvClientSecret, "s")
	t.Setenv(EnvQueueDir, t.TempDir())
	cfg, on, err := FromEnv()
	if !on || err != nil || cfg.ClientSecret != "s" || cfg.MaxQueued != 10000 {
		t.Fatalf("on=%v err=%v", on, err)
	}
}

// ---- retries, rate limits, paging ----

func TestRetryAfterParsingAndDelay(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for in, want := range map[string]time.Duration{
		"": 0, "7": 7 * time.Second, "-3": 0, "junk": 0,
		now.Add(30 * time.Second).Format(http.TimeFormat): 30 * time.Second,
		now.Add(-time.Hour).Format(http.TimeFormat):       0,
	} {
		if got := parseRetryAfter(in, now); got != want {
			t.Errorf("parseRetryAfter(%q) = %v, want %v", in, got, want)
		}
	}

	c := &Client{cfg: Config{BaseBackoff: time.Second, MaxBackoff: 8 * time.Second, MaxWait: time.Minute}}
	seen := map[time.Duration]bool{}
	for attempt := 0; attempt < 70; attempt++ {
		ceiling := 8 * time.Second
		if attempt < 3 {
			ceiling = time.Second << attempt
		}
		d := c.delay(attempt, &statusError{status: 500})
		if d <= 0 || d > ceiling {
			t.Fatalf("attempt %d: delay %v outside (0, %v]", attempt, d, ceiling)
		}
		seen[d] = true
	}
	if len(seen) < 10 {
		t.Error("backoff has no jitter")
	}
	if d := c.delay(0, &statusError{status: 429, retryAfter: 20 * time.Second}); d < 20*time.Second || d > 21*time.Second {
		t.Errorf("Retry-After 20s gave %v", d)
	}
	if d := c.delay(0, &statusError{status: 429, retryAfter: time.Hour}); d > 61*time.Second {
		t.Errorf("Retry-After was not capped: %v", d)
	}
}

func TestExporterWaitsForRetryAfter(t *testing.T) {
	m := newMock(t)
	m.set(func() { m.failPost = []failure{{status: 429, retryAfter: "1"}} })
	x, _ := testExporter(t, testConfig(m, t.TempDir()))
	start := time.Now()
	x.Record(blocked("r1"))
	waitFor(t, "delivery", func() bool { return len(m.stored()) == 1 })
	if waited := time.Since(start); waited < time.Second {
		t.Errorf("retried after %v, Retry-After was 1s", waited)
	}
	if m.posts != 2 {
		t.Errorf("posts = %d, want 2", m.posts)
	}
}

// The platform stores the event but the reply is lost. The retry carries the
// same key, so the platform keeps one copy.
func TestLostReplyDoesNotDuplicate(t *testing.T) {
	m := newMock(t)
	m.set(func() { m.failPost = []failure{{status: 502, storeFirst: true}} })
	dir := t.TempDir()
	x, _ := testExporter(t, testConfig(m, dir))
	x.Record(blocked("r1"))
	waitFor(t, "queue to empty", func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.posts == 2 && queued(t, dir) == 0
	})
	if len(m.stored()) != 1 {
		t.Fatalf("stored %d copies", len(m.stored()))
	}
	if m.keys[0] == "" || m.keys[0] != m.keys[1] {
		t.Fatalf("idempotency keys differ: %q %q", m.keys[0], m.keys[1])
	}
	if m.stored()[0].FindingInfo.UID != m.keys[0] {
		t.Error("finding uid and idempotency key differ")
	}
}

func TestQueueKeepsEventsWhileDownAndAfterRestart(t *testing.T) {
	m := newMock(t)
	m.set(func() { m.down = true })
	dir := t.TempDir()
	x, _ := testExporter(t, testConfig(m, dir))
	for i := 0; i < 5; i++ {
		x.Record(blocked(fmt.Sprintf("r%d", i)))
	}
	x.Close() // shutdown while the platform is down
	if n := queued(t, dir); n != 5 {
		t.Fatalf("%d events on disk, want 5", n)
	}
	if len(m.stored()) != 0 {
		t.Fatal("mock stored an event while down")
	}

	m.set(func() { m.down = false })
	testExporter(t, testConfig(m, dir))
	waitFor(t, "delivery after restart", func() bool { return queued(t, dir) == 0 })
	got := m.stored()
	if len(got) != 5 {
		t.Fatalf("stored %d, want 5", len(got))
	}
	for i, ev := range got {
		if ev.Unmapped.RequestID != fmt.Sprintf("r%d", i) {
			t.Errorf("position %d holds %s: order not kept", i, ev.Unmapped.RequestID)
		}
	}
}

func TestUnreachableHostKeepsEvents(t *testing.T) {
	m := newMock(t)
	dir := t.TempDir()
	cfg := testConfig(m, dir)
	m.srv.Close() // nothing is listening at all
	x, _ := testExporter(t, cfg)
	x.Record(blocked("r1"))
	x.Close()
	if n := queued(t, dir); n != 1 {
		t.Fatalf("%d events on disk, want 1", n)
	}
}

func TestRejectedEventIsSetAside(t *testing.T) {
	m := newMock(t)
	m.set(func() { m.failPost = []failure{{status: 400}} })
	dir := t.TempDir()
	x, _ := testExporter(t, testConfig(m, dir))
	x.Record(blocked("bad"))
	x.Record(blocked("good"))
	waitFor(t, "second event", func() bool { return len(m.stored()) == 1 && queued(t, dir) == 0 })
	if m.stored()[0].Unmapped.RequestID != "good" {
		t.Error("wrong event delivered")
	}
	kept, err := os.ReadDir(filepath.Join(dir, deadDir))
	if err != nil || len(kept) != 1 {
		t.Fatalf("rejected folder has %d files, err=%v", len(kept), err)
	}
}

func TestFullQueueDropsAndCounts(t *testing.T) {
	m := newMock(t)
	m.set(func() { m.down = true })
	dir := t.TempDir()
	cfg := testConfig(m, dir)
	cfg.MaxQueued = 3
	x, _ := testExporter(t, cfg)
	for i := 0; i < 10; i++ {
		x.Record(blocked("r"))
	}
	x.Close()
	if queued(t, dir) != 3 || x.Dropped() != 7 {
		t.Fatalf("queued=%d dropped=%d, want 3 and 7", queued(t, dir), x.Dropped())
	}
}

func TestRecordDoesNotBlockAndIsSafeAfterClose(t *testing.T) {
	m := newMock(t)
	m.set(func() { m.down = true })
	x, _ := testExporter(t, testConfig(m, t.TempDir()))
	var wg sync.WaitGroup
	start := time.Now()
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				x.Record(blocked("r"))
			}
		}()
	}
	wg.Wait()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("Record blocked: %v", d)
	}
	x.Close()
	x.Close()
	before := x.Dropped()
	x.Record(blocked("late"))
	if x.Dropped() != before+1 {
		t.Error("late record not counted")
	}
}

func TestListFollowsPages(t *testing.T) {
	m := newMock(t)
	c := testClient(t, m)
	for i := 0; i < 7; i++ {
		body, _ := json.Marshal(ToEvent(blocked(fmt.Sprintf("r%d", i)), fmt.Sprintf("u%d", i)))
		if err := c.Send(context.Background(), fmt.Sprintf("u%d", i), body); err != nil {
			t.Fatal(err)
		}
	}
	// A rate limit, a server error and a revoked token in the middle of reading.
	m.set(func() {
		m.failList = []failure{{status: 429, retryAfter: "0"}, {status: 500}}
		m.tokens = map[string]bool{}
	})
	got, err := c.List(context.Background(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 7 || got[0].FindingInfo.UID != "u0" || got[6].FindingInfo.UID != "u6" {
		t.Fatalf("got %d findings", len(got))
	}
}

func TestListStopsOnBadServer(t *testing.T) {
	var reply atomic.Value
	var status atomic.Int32
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			fmt.Fprint(w, `{"access_token":"t","expires_in":3600}`)
			return
		}
		gets.Add(1)
		w.WriteHeader(int(status.Load()))
		fmt.Fprint(w, reply.Load())
	}))
	defer srv.Close()
	c, err := NewClient(Config{BaseURL: srv.URL, TokenURL: srv.URL + "/oauth/token", ClientID: "a", ClientSecret: "b", QueueDir: t.TempDir(), BaseBackoff: time.Millisecond, MaxBackoff: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		status, gets int32
		body         string
	}{
		"repeated token": {200, 2, `{"items":[],"next_page_token":"x"}`},
		"not json":       {200, 1, `<html>`},
		"always failing": {500, maxReadAttempts, ``},
		"forbidden":      {403, 1, ``},
	} {
		status.Store(tc.status)
		reply.Store(tc.body)
		gets.Store(0)
		if _, err := c.List(context.Background(), 1); err == nil {
			t.Errorf("%s: no error", name)
		}
		if gets.Load() != tc.gets {
			t.Errorf("%s: %d requests, want %d", name, gets.Load(), tc.gets)
		}
	}
}

// ---- secrets ----

// A server that echoes credentials in its error bodies must not get them into
// the logs, the error strings or the queue files.
func TestSecretsNeverLogged(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte(testClientID + ":" + testSecret))
	m := newMock(t)
	m.set(func() { m.tokenStatus = 400 })
	dir := t.TempDir()
	x, logs := testExporter(t, testConfig(m, dir))
	x.Record(blocked("r1"))
	waitFor(t, "a logged failure", func() bool { return strings.Contains(logs.String(), "export.retry_later") })

	m.set(func() { m.tokenStatus = 0; m.failPost = []failure{{status: 500}, {status: 400}} })
	waitFor(t, "rejection", func() bool { return strings.Contains(logs.String(), "export.rejected") })
	x.Close()

	_, err := testClient(t, m).List(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	m.set(func() { m.tokenStatus = 401 })
	_, tokenErr := testClient(t, m).List(context.Background(), 1)
	if tokenErr == nil {
		t.Fatal("want a token error")
	}

	var files strings.Builder
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			b, _ := os.ReadFile(p)
			files.Write(b)
		}
		return nil
	})
	for where, text := range map[string]string{"logs": logs.String(), "error": tokenErr.Error(), "queue": files.String()} {
		for _, secret := range []string{testSecret, basic, "mock-token-", "Bearer "} {
			if strings.Contains(text, secret) {
				t.Errorf("%s contains a credential (%s...)", where, secret[:4])
			}
		}
	}
	if files.Len() == 0 {
		t.Error("expected the rejected event on disk")
	}
}
