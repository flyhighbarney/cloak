package export

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cloakline/internal/httpclient"
)

// Environment variables. The client ID and secret are read from the
// environment only; there is no config-file field for them.
const (
	EnvURL          = "CLOAK_EXPORT_URL"
	EnvTokenURL     = "CLOAK_EXPORT_TOKEN_URL"
	EnvClientID     = "CLOAK_EXPORT_CLIENT_ID"
	EnvClientSecret = "CLOAK_EXPORT_CLIENT_SECRET"
	EnvScope        = "CLOAK_EXPORT_SCOPE"
	EnvQueueDir     = "CLOAK_EXPORT_QUEUE_DIR"
	EnvAllowPrivate = "CLOAK_EXPORT_ALLOW_PRIVATE"
)

// Config is the connector configuration.
type Config struct {
	BaseURL      string // API base; events go to BaseURL + "/v1/findings"
	TokenURL     string // OAuth 2.0 token endpoint
	ClientID     string
	ClientSecret string
	Scope        string // optional
	QueueDir     string
	AllowPrivate bool // permit a platform on a private network address

	// Zero values take the defaults below.
	MaxQueued   int           // 10000 events
	BaseBackoff time.Duration // 1s
	MaxBackoff  time.Duration // 1m
	MaxWait     time.Duration // longest honored Retry-After, 5m
}

// FromEnv reads the configuration. It returns ok=false, with no error, when
// CLOAK_EXPORT_URL is unset: export is off by default.
func FromEnv() (cfg Config, ok bool, err error) {
	cfg = Config{
		BaseURL:      os.Getenv(EnvURL),
		TokenURL:     os.Getenv(EnvTokenURL),
		ClientID:     os.Getenv(EnvClientID),
		ClientSecret: os.Getenv(EnvClientSecret),
		Scope:        os.Getenv(EnvScope),
		QueueDir:     os.Getenv(EnvQueueDir),
		AllowPrivate: strings.EqualFold(os.Getenv(EnvAllowPrivate), "true"),
	}
	if cfg.BaseURL == "" {
		return Config{}, false, nil
	}
	if cfg.QueueDir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return Config{}, false, fmt.Errorf("export: set %s: %w", EnvQueueDir, err)
		}
		cfg.QueueDir = filepath.Join(base, "cloakline", "export-queue")
	}
	if err := cfg.validate(); err != nil {
		return Config{}, false, err
	}
	return cfg, true, nil
}

func (c *Config) validate() error {
	if c.ClientID == "" || c.ClientSecret == "" {
		return fmt.Errorf("export: %s and %s are required", EnvClientID, EnvClientSecret)
	}
	if err := checkURL(EnvURL, c.BaseURL); err != nil {
		return err
	}
	if err := checkURL(EnvTokenURL, c.TokenURL); err != nil {
		return err
	}
	if c.QueueDir == "" {
		return errors.New("export: queue directory is required")
	}
	if c.MaxQueued <= 0 {
		c.MaxQueued = 10000
	}
	if c.BaseBackoff <= 0 {
		c.BaseBackoff = time.Second
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = time.Minute
	}
	if c.MaxWait <= 0 {
		c.MaxWait = 5 * time.Minute
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	return nil
}

// checkURL requires https, except for a loopback address used in testing.
// Error messages do not repeat the value, which could hold a credential.
func checkURL(name, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("export: %s is not a valid URL", name)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("export: %s must not contain user info, a query or a fragment", name)
	}
	if u.Scheme == "https" || (u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return nil
	}
	return fmt.Errorf("export: %s must use https", name)
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// client returns an HTTP client that can reach only the host of rawURL and
// never follows a redirect, so a credential cannot be carried elsewhere.
func (c *Config) client(rawURL string) (*http.Client, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("export: invalid URL")
	}
	p := httpclient.StrictPolicy(u.Hostname())
	p.AllowSchemes = []string{u.Scheme}
	p.AllowLoopback = isLoopbackHost(u.Hostname())
	p.AllowPrivate = c.AllowPrivate
	p.RequestTimeout = 20 * time.Second
	hc := httpclient.New(p)
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return hc, nil
}
