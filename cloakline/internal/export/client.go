package export

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxResponseBytes = 1 << 20
	defaultTokenLife = 5 * time.Minute
	maxReadAttempts  = 5
	maxPages         = 1000
)

// Client talks to the platform. It is safe for concurrent use.
type Client struct {
	cfg   Config
	api   *http.Client
	token *http.Client
	now   func() time.Time

	mu      sync.Mutex
	access  string
	refresh time.Time // fetch a new token at or after this time
}

// NewClient validates cfg and returns a Client.
func NewClient(cfg Config) (*Client, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	apiHC, err := cfg.client(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	tokHC, err := cfg.client(cfg.TokenURL)
	if err != nil {
		return nil, err
	}
	return &Client{cfg: cfg, api: apiHC, token: tokHC, now: time.Now}, nil
}

var errBadResponse = errors.New("export: unusable response")

// statusError is a non-success HTTP response. It deliberately carries no
// response body: a server can echo credentials or event data back.
type statusError struct {
	op         string
	status     int
	retryAfter time.Duration // zero if the server gave none
}

func (e *statusError) Error() string {
	return fmt.Sprintf("export: %s returned HTTP %d", e.op, e.status)
}

// permanent reports whether sending the same event again cannot succeed.
func permanent(err error) bool {
	var se *statusError
	if !errors.As(err, &se) || se.op != opSend {
		return false
	}
	switch se.status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge,
		http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	}
	return false
}

const (
	opSend  = "send"
	opList  = "list"
	opToken = "token request"
)

// accessToken returns a cached token, fetching a new one shortly before the
// old one expires.
func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.access != "" && c.now().Before(c.refresh) {
		return c.access, nil
	}

	form := url.Values{"grant_type": {"client_credentials"}}
	if c.cfg.Scope != "" {
		form.Set("scope", c.cfg.Scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("export: could not build token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	// RFC 6749 section 2.3.1: form-encode both values before Basic auth.
	req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))

	sent := c.now()
	resp, err := c.token.Do(req)
	if err != nil {
		return "", fmt.Errorf("export: token request failed: %w", err)
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return "", c.statusErr(opToken, resp)
	}
	var body struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&body); err != nil {
		return "", errors.New("export: token response is not valid JSON")
	}
	if body.AccessToken == "" || (body.TokenType != "" && !strings.EqualFold(body.TokenType, "bearer")) {
		return "", errors.New("export: token response has no bearer token")
	}
	life := time.Duration(body.ExpiresIn) * time.Second
	if life <= 0 {
		life = defaultTokenLife
	}
	// Refresh 60s early, or a tenth of the lifetime early for short tokens.
	margin := min(time.Minute, life/10)
	c.access, c.refresh = body.AccessToken, sent.Add(life-margin)
	return c.access, nil
}

// forget drops the cached token if it is still the rejected one.
func (c *Client) forget(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.access == token {
		c.access = ""
	}
}

// do sends one authorized request. On 401 it gets a fresh token and tries
// once more.
func (c *Client) do(ctx context.Context, op, method, target string, body []byte, idemKey string) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		tok, err := c.accessToken(ctx)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err != nil {
			return nil, errors.New("export: could not build request")
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		resp, err := c.api.Do(req)
		if err != nil {
			return nil, fmt.Errorf("export: %s failed: %w", op, err)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			c.forget(tok)
			if attempt == 0 {
				drain(resp)
				continue
			}
		}
		return resp, nil
	}
}

// Send delivers one serialized event. The same idempotency key must be used
// for every retry of the same event. A 409 means the platform already has it.
func (c *Client) Send(ctx context.Context, idemKey string, payload []byte) error {
	resp, err := c.do(ctx, opSend, http.MethodPost, c.cfg.BaseURL+"/v1/findings", payload, idemKey)
	if err != nil {
		return err
	}
	defer drain(resp)
	if (resp.StatusCode >= 200 && resp.StatusCode < 300) || resp.StatusCode == http.StatusConflict {
		return nil
	}
	return c.statusErr(opSend, resp)
}

// List reads back every finding the platform holds, following page tokens.
func (c *Client) List(ctx context.Context, pageSize int) ([]Event, error) {
	var all []Event
	seen := map[string]bool{}
	pageToken := ""
	for page := 0; page < maxPages; page++ {
		q := url.Values{}
		if pageSize > 0 {
			q.Set("page_size", strconv.Itoa(pageSize))
		}
		if pageToken != "" {
			q.Set("page_token", pageToken)
		}
		items, next, err := c.listPage(ctx, c.cfg.BaseURL+"/v1/findings?"+q.Encode())
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if next == "" {
			return all, nil
		}
		if seen[next] {
			return nil, errors.New("export: platform repeated a page token")
		}
		seen[next] = true
		pageToken = next
	}
	return nil, fmt.Errorf("export: more than %d pages", maxPages)
}

func (c *Client) listPage(ctx context.Context, target string) ([]Event, string, error) {
	for attempt := 0; ; attempt++ {
		items, next, err := c.listOnce(ctx, target)
		if err == nil {
			return items, next, nil
		}
		var se *statusError
		retryable := !errors.Is(err, errBadResponse) &&
			(!errors.As(err, &se) || se.status == http.StatusTooManyRequests || se.status >= 500)
		if !retryable || attempt+1 >= maxReadAttempts {
			return nil, "", err
		}
		if err := sleep(ctx, c.delay(attempt, err)); err != nil {
			return nil, "", err
		}
	}
}

func (c *Client) listOnce(ctx context.Context, target string) ([]Event, string, error) {
	resp, err := c.do(ctx, opList, http.MethodGet, target, nil, "")
	if err != nil {
		return nil, "", err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, "", c.statusErr(opList, resp)
	}
	var body struct {
		Items []Event `json:"items"`
		Next  string  `json:"next_page_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&body); err != nil {
		return nil, "", fmt.Errorf("%w: list is not valid JSON", errBadResponse)
	}
	return body.Items, body.Next, nil
}

func (c *Client) statusErr(op string, resp *http.Response) error {
	return &statusError{op: op, status: resp.StatusCode, retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), c.now())}
}

// parseRetryAfter accepts both forms: a number of seconds or an HTTP date.
func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n < 0 {
			return 0
		}
		return time.Duration(min(n, 86400)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// delay is how long to wait before retry number attempt (counting from 0):
// the server's Retry-After if it sent one, otherwise exponential backoff with
// full jitter.
func (c *Client) delay(attempt int, err error) time.Duration {
	var se *statusError
	if errors.As(err, &se) && se.retryAfter > 0 {
		return min(se.retryAfter, c.cfg.MaxWait) + jitter(c.cfg.BaseBackoff)
	}
	ceiling := c.cfg.BaseBackoff
	for i := 0; i < attempt && ceiling < c.cfg.MaxBackoff; i++ {
		ceiling *= 2
	}
	return jitter(min(ceiling, c.cfg.MaxBackoff))
}

func jitter(limit time.Duration) time.Duration {
	if limit <= 0 {
		return 0
	}
	return rand.N(limit) + 1
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
	_ = resp.Body.Close()
}
