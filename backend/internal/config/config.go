// Package config loads service configuration from environment variables.
//
// Configuration only comes from the environment (no config files with
// deployment data in the repository). Secret values are never included in
// errors, String() output or structured logs (SEC-41, SEC-61).
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/secrets"
)

// Config holds the settings shared by the api and worker services.
type Config struct {
	// HTTPAddr is the listen address of the api service.
	HTTPAddr string
	LogLevel slog.Level
	DB       DB
	Session  Session
	// TrustedProxies are the operator's reverse proxies (CIDRs) whose
	// X-Forwarded-For entries are skipped when resolving the client IP.
	TrustedProxies []netip.Prefix
	Bootstrap      Bootstrap
	// SecretsKey encrypts secrets at rest (SEC-40). Required by the api;
	// see RequireSecretsKey.
	SecretsKey SecretKey
	Uploads    Uploads
	// ZapTimeout is how long a scan of a target may take (F-007). The worker
	// applies it, and the api says it to whoever launches one.
	ZapTimeout time.Duration
	// SourceURL is where the source code of a modified version is, for the
	// link in the web (F-016). Empty: that of whisker.
	SourceURL string
}

// Uploads holds where uploaded archives are stored and the limits they must
// meet (F-003, SEC-13).
type Uploads struct {
	// Dir is the storage volume shared by the api and the worker.
	Dir string
	// MaxArchiveBytes caps the uploaded file.
	MaxArchiveBytes int64
	// MaxExtractedBytes, MaxFiles, MaxPathBytes and MaxPathDepth bound
	// what one archive may expand to.
	MaxExtractedBytes int64
	MaxFiles          int
	MaxPathBytes      int
	MaxPathDepth      int
	// MaxConcurrent caps uploads received at the same time by one api.
	MaxConcurrent int
	// CodeRetention: the code a scan used is deleted this long after the
	// scan finishes (F-003, SEC-43). Used by the worker.
	CodeRetention time.Duration
}

const mib = 1 << 20

// LoadUploads reads the UPLOAD_* variables. It stands alone because the
// sandboxed `worker extract` container gets these and nothing else.
func LoadUploads(getenv func(string) string) (Uploads, error) {
	var errs []error
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	number := func(key string, def, minimum, maximum int) int {
		n, err := strconv.Atoi(get(key, strconv.Itoa(def)))
		if err != nil || n < minimum || n > maximum {
			errs = append(errs, fmt.Errorf("%s must be a whole number between %d and %d", key, minimum, maximum))
			return 0
		}
		return n
	}
	u := Uploads{
		Dir:               get("UPLOAD_DIR", "/var/lib/whisker/uploads"),
		MaxArchiveBytes:   int64(number("UPLOAD_MAX_ARCHIVE_MB", 500, 1, 64*1024)) * mib,
		MaxExtractedBytes: int64(number("UPLOAD_MAX_EXTRACTED_MB", 2048, 1, 1024*1024)) * mib,
		MaxFiles:          number("UPLOAD_MAX_FILES", 100_000, 1, 10_000_000),
		MaxPathBytes:      number("UPLOAD_MAX_PATH_BYTES", 1024, 64, 4096),
		MaxPathDepth:      number("UPLOAD_MAX_PATH_DEPTH", 64, 2, 256),
		MaxConcurrent:     number("UPLOAD_MAX_CONCURRENT", 4, 1, 64),
		CodeRetention:     time.Duration(number("CODE_RETENTION_DAYS", 30, 1, 3650)) * 24 * time.Hour,
	}
	if !strings.HasPrefix(u.Dir, "/") {
		errs = append(errs, errors.New("UPLOAD_DIR must be an absolute path"))
	}
	if len(errs) > 0 {
		return Uploads{}, errors.Join(errs...)
	}
	return u, nil
}

// SecretKey is key material that never appears in output.
type SecretKey []byte

func (SecretKey) String() string             { return redacted }
func (SecretKey) GoString() string           { return redacted }
func (SecretKey) LogValue() slog.Value       { return slog.StringValue(redacted) }
func (SecretKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// MarshalJSON keeps the key out of JSON (including slog's JSON fallback).
func (SecretKey) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// LogValue logs the configuration without any secret: slog's JSON handler
// would otherwise serialise nested structs field by field.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("http_addr", c.HTTPAddr),
		slog.String("log_level", c.LogLevel.String()),
		slog.Any("db", c.DB),
		slog.Duration("session_idle_timeout", c.Session.IdleTimeout),
		slog.Duration("session_absolute_timeout", c.Session.AbsoluteTimeout),
		slog.Int("trusted_proxies", len(c.TrustedProxies)),
		slog.Any("bootstrap", c.Bootstrap),
		slog.Bool("secrets_key_set", len(c.SecretsKey) > 0),
		slog.Any("uploads", c.Uploads),
	)
}

// RequireSecretsKey reports a missing SECRETS_ENCRYPTION_KEY for services
// that store encrypted secrets.
func (c Config) RequireSecretsKey() error {
	if len(c.SecretsKey) == 0 {
		return errors.New("SECRETS_ENCRYPTION_KEY is required: generate one with `make secret-key`")
	}
	return nil
}

// Session holds the session timeouts (SEC-23).
type Session struct {
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
}

// Bootstrap holds the optional first-admin credentials (SEC-25).
type Bootstrap struct {
	Username string
	Password string
}

// Set reports whether both bootstrap variables are present.
func (b Bootstrap) Set() bool { return b.Username != "" && b.Password != "" }

// String implements fmt.Stringer without the password.
func (b Bootstrap) String() string {
	if b.Password == "" {
		return "{username:" + b.Username + "}"
	}
	return "{username:" + b.Username + " password:" + redacted + "}"
}

// GoString keeps %#v from printing the password.
func (b Bootstrap) GoString() string { return b.String() }

// LogValue implements slog.LogValuer without the password.
func (b Bootstrap) LogValue() slog.Value {
	return slog.GroupValue(slog.String("username", b.Username), slog.Bool("password_set", b.Password != ""))
}

// DB holds the PostgreSQL connection settings.
type DB struct {
	Host     string
	Port     int
	Name     string
	User     string
	Password string
	SSLMode  string
}

const redacted = "[REDACTED]"

var validSSLModes = map[string]bool{
	"disable": true, "allow": true, "prefer": true,
	"require": true, "verify-ca": true, "verify-full": true,
}

// Load reads the configuration using getenv (usually os.Getenv).
// All problems are reported together; messages name variables, never values.
func Load(getenv func(string) string) (Config, error) {
	var errs []error
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	// Passwords keep surrounding whitespace (it may be intentional);
	// names are trimmed like every other value.
	required := func(key string, trim bool) string {
		v := getenv(key)
		if strings.TrimSpace(v) == "" {
			errs = append(errs, fmt.Errorf("%s is required", key))
		}
		if trim {
			v = strings.TrimSpace(v)
		}
		return v
	}

	cfg := Config{
		HTTPAddr: get("HTTP_ADDR", ":8080"),
		DB: DB{
			Host:     get("POSTGRES_HOST", "postgres"),
			Name:     required("POSTGRES_DB", true),
			User:     required("POSTGRES_USER", true),
			Password: required("POSTGRES_PASSWORD", false),
			SSLMode:  get("POSTGRES_SSLMODE", "disable"),
		},
	}

	if err := cfg.LogLevel.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, errors.New("LOG_LEVEL must be one of debug, info, warn, error"))
	}

	port, err := strconv.Atoi(get("POSTGRES_PORT", "5432"))
	if err != nil || port < 1 || port > 65535 {
		errs = append(errs, errors.New("POSTGRES_PORT must be a TCP port number"))
	}
	cfg.DB.Port = port

	if !validSSLModes[cfg.DB.SSLMode] {
		errs = append(errs, errors.New("POSTGRES_SSLMODE is not a valid libpq sslmode"))
	}

	if _, err := ParseHTTPAddr(cfg.HTTPAddr); err != nil {
		errs = append(errs, err)
	}

	duration := func(key, def string, min, max time.Duration) (time.Duration, bool) {
		d, err := time.ParseDuration(get(key, def))
		if err != nil || d < min || d > max {
			errs = append(errs, fmt.Errorf("%s must be a duration between %s and %s", key, min, max))
			return 0, false
		}
		return d, true
	}
	var idleOK, absOK bool
	cfg.Session.IdleTimeout, idleOK = duration("SESSION_IDLE_TIMEOUT", "30m", time.Minute, 24*time.Hour)
	cfg.Session.AbsoluteTimeout, absOK = duration("SESSION_ABSOLUTE_TIMEOUT", "12h", time.Hour, 30*24*time.Hour)
	if idleOK && absOK && cfg.Session.AbsoluteTimeout < cfg.Session.IdleTimeout {
		errs = append(errs, errors.New("SESSION_ABSOLUTE_TIMEOUT must not be shorter than SESSION_IDLE_TIMEOUT"))
	}

	cfg.ZapTimeout = zapTimeout(get, &errs)

	if raw := get("SOURCE_URL", ""); raw != "" {
		// Everyone who signs in sees it, so it cannot have a password.
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			errs = append(errs, errors.New("SOURCE_URL must be an http or https address, without a user name or password"))
		} else {
			cfg.SourceURL = u.String()
		}
	}

	for _, field := range strings.FieldsFunc(get("TRUSTED_PROXIES", ""), func(r rune) bool { return r == ',' || r == ' ' }) {
		prefix, err := netip.ParsePrefix(field)
		if err != nil {
			errs = append(errs, errors.New("TRUSTED_PROXIES must be a comma-separated list of CIDRs"))
			break
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix.Masked())
	}

	if raw := get("SECRETS_ENCRYPTION_KEY", ""); raw != "" {
		key, err := secrets.ParseKey(raw)
		if err != nil {
			errs = append(errs, errors.New("SECRETS_ENCRYPTION_KEY must be 32 random bytes, base64-encoded"))
		}
		cfg.SecretsKey = key
	}

	// Both or neither; the password keeps surrounding whitespace.
	cfg.Bootstrap = Bootstrap{
		Username: get("BOOTSTRAP_ADMIN_USERNAME", ""),
		Password: getenv("BOOTSTRAP_ADMIN_PASSWORD"),
	}
	if (cfg.Bootstrap.Username == "") != (strings.TrimSpace(cfg.Bootstrap.Password) == "") {
		errs = append(errs, errors.New("BOOTSTRAP_ADMIN_USERNAME and BOOTSTRAP_ADMIN_PASSWORD must be set together"))
	}
	if strings.TrimSpace(cfg.Bootstrap.Password) == "" {
		cfg.Bootstrap.Password = ""
	}

	uploads, err := LoadUploads(getenv)
	if err != nil {
		errs = append(errs, err)
	}
	cfg.Uploads = uploads

	if len(errs) > 0 {
		return Config{}, fmt.Errorf("invalid configuration: %w", errors.Join(errs...))
	}
	return cfg, nil
}

// ParseHTTPAddr validates the api listen address and returns the URL the
// local container healthcheck must call. Only all-interfaces (":8080",
// "0.0.0.0:8080", "[::]:8080") or loopback hosts are accepted, so the
// healthcheck always reaches the server on the loopback interface.
func ParseHTTPAddr(addr string) (healthURL string, err error) {
	addr = strings.TrimSpace(addr)
	invalid := errors.New("HTTP_ADDR must be :port, 0.0.0.0:port, [::]:port or a loopback address with a port")
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", invalid
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", invalid
	}
	probeHost := "127.0.0.1"
	switch host {
	case "", "0.0.0.0":
	case "::":
		probeHost = "::1"
	default:
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", invalid
		}
		probeHost = ip.String()
	}
	return "http://" + net.JoinHostPort(probeHost, strconv.Itoa(port)) + "/api/v1/health", nil
}

// ConnString returns the libpq URL for pgx. It contains the password:
// pass it to the driver only, never log it.
func (d DB) ConnString() string {
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(d.User, d.Password),
		Host:     net.JoinHostPort(d.Host, strconv.Itoa(d.Port)),
		Path:     "/" + d.Name,
		RawQuery: url.Values{"sslmode": {d.SSLMode}}.Encode(),
	}
	return u.String()
}

// String implements fmt.Stringer without the password.
func (d DB) String() string {
	return fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=%s",
		d.User, redacted, net.JoinHostPort(d.Host, strconv.Itoa(d.Port)), d.Name, d.SSLMode)
}

// GoString keeps %#v from printing the password.
func (d DB) GoString() string { return d.String() }

// LogValue implements slog.LogValuer without the password.
func (d DB) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("host", d.Host),
		slog.Int("port", d.Port),
		slog.String("name", d.Name),
		slog.String("user", d.User),
		slog.String("sslmode", d.SSLMode),
	)
}

// LoadLogLevel reads LOG_LEVEL, for the services with no other setting.
func LoadLogLevel(getenv func(string) string) (slog.Level, error) {
	level := slog.LevelInfo
	if v := getenv("LOG_LEVEL"); v != "" {
		if err := level.UnmarshalText([]byte(v)); err != nil {
			return 0, errors.New("LOG_LEVEL must be one of debug, info, warn, error")
		}
	}
	return level, nil
}
