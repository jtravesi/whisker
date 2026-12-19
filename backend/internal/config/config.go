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
	"net/url"
	"strconv"
	"strings"
)

// Config holds the settings shared by the api and worker services.
type Config struct {
	// HTTPAddr is the listen address of the api service.
	HTTPAddr string
	LogLevel slog.Level
	DB       DB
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
