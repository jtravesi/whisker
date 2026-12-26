package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Jobs holds how the worker runs sandboxed tool jobs (SEC-10..12).
type Jobs struct {
	// ProxyURL is the dockerproxy service: the worker's only way to Docker.
	ProxyURL string
	// UploadsVolume is the Docker volume holding stored archives, as the
	// daemon names it. Extraction jobs mount one archive of it.
	UploadsVolume string
	Extract       Extract
	// ScanConcurrency bounds the scan tool jobs running at once (F-004).
	ScanConcurrency int
	Opengrep        Opengrep
	Trivy           Trivy
	Zap             Zap
}

// Zap holds the limits of the jobs that scan targets (F-007).
type Zap struct {
	Image string
	// Timeout is the whole job; CrawlTimeout, the part to find pages.
	Timeout, CrawlTimeout time.Duration
	MemoryBytes           int64
	NanoCPUs              int64
	MaxOutputBytes        int
	// Concurrency bounds the jobs running at once, apart from
	// ScanConcurrency.
	Concurrency int
	// ScansVolume has the socket of each scan in the scope-gateway, as the
	// daemon names it.
	ScansVolume string
}

// Trivy holds the image and limits of both Trivy jobs (F-005, F-006).
type Trivy struct {
	Image          string
	Timeout        time.Duration
	MemoryBytes    int64
	NanoCPUs       int64
	MaxOutputBytes int
	// DBVolume is the vulnerability database volume, as the daemon names
	// it; DBDir is where the worker has it mounted, read-only.
	DBVolume string
	DBDir    string
}

// Opengrep holds the Opengrep job's image and limits (F-004).
type Opengrep struct {
	Image          string
	Timeout        time.Duration
	MemoryBytes    int64
	NanoCPUs       int64
	MaxOutputBytes int
	FileTimeout    time.Duration
	MaxFileBytes   int64
}

// Extract holds the extraction job's image and limits (F-003).
type Extract struct {
	// Image is the worker's own image, which holds `worker extract`.
	Image       string
	Timeout     time.Duration
	MemoryBytes int64
	NanoCPUs    int64
	Concurrency int
}

// LoadJobs reads the worker's job settings.
func LoadJobs(getenv func(string) string) (Jobs, error) {
	var errs []error
	get := envGetter(getenv)
	number := numberParser(get, &errs)

	j := Jobs{
		ProxyURL:      get("DOCKER_PROXY_URL", "http://docker-proxy:2375"),
		UploadsVolume: get("UPLOADS_VOLUME", "whisker_uploads"),
		Extract: Extract{
			Image: get("EXTRACT_IMAGE", "whisker-backend:local"),
			// Upper bounds match the proxy's default caps
			// (DOCKER_PROXY_MAX_MEMORY_MB, DOCKER_PROXY_MAX_CPUS).
			MemoryBytes: int64(number("EXTRACT_MEMORY_MB", 512, 64, 8192)) * mib,
			NanoCPUs:    int64(number("EXTRACT_CPUS", 1, 1, 4)) * 1e9,
			Concurrency: number("EXTRACT_CONCURRENCY", 2, 1, 16),
		},
		ScanConcurrency: number("SCAN_CONCURRENCY", 2, 1, 16),
		Opengrep: Opengrep{
			Image:       get("OPENGREP_IMAGE", "whisker-opengrep:local"),
			MemoryBytes: int64(number("OPENGREP_MEMORY_MB", 2048, 256, 8192)) * mib,
			NanoCPUs:    int64(number("OPENGREP_CPUS", 2, 1, 4)) * 1e9,
			// The job's log file holds about six times this plus 32 MiB
			// (opengrep.LogMaxBytes): at 64, within the proxy's default
			// DOCKER_PROXY_MAX_LOG_MB (512).
			MaxOutputBytes: number("OPENGREP_MAX_OUTPUT_MB", 32, 1, 64) * mib,
			MaxFileBytes:   int64(number("OPENGREP_MAX_FILE_KB", 1024, 16, 102400)) * 1024,
		},
		Trivy: Trivy{
			Image:          get("TRIVY_IMAGE", "whisker-trivy:local"),
			MemoryBytes:    int64(number("TRIVY_MEMORY_MB", 2048, 256, 8192)) * mib,
			NanoCPUs:       int64(number("TRIVY_CPUS", 2, 1, 4)) * 1e9,
			MaxOutputBytes: number("TRIVY_MAX_OUTPUT_MB", 32, 1, 64) * mib,
			DBVolume:       get("TRIVY_DB_VOLUME", "whisker_trivy-db"),
			DBDir:          get("TRIVY_DB_DIR", "/var/lib/whisker/trivy-db"),
		},
		Zap: Zap{
			Image: get("ZAP_IMAGE", "whisker-zap:local"),
			// Java and a browser do not fit in less.
			MemoryBytes:    int64(number("ZAP_MEMORY_MB", 4096, 2048, 8192)) * mib,
			NanoCPUs:       int64(number("ZAP_CPUS", 2, 1, 4)) * 1e9,
			MaxOutputBytes: number("ZAP_MAX_OUTPUT_MB", 32, 1, 64) * mib,
			Concurrency:    number("ZAP_CONCURRENCY", 1, 1, 8),
			ScansVolume:    get("GATEWAY_SCANS_VOLUME", "whisker_gateway-scans"),
		},
	}
	j.Zap.Timeout = zapTimeout(get, &errs)
	j.Zap.CrawlTimeout = duration(get, &errs, "ZAP_CRAWL_TIMEOUT", "30m", time.Minute, 12*time.Hour)
	if j.Zap.Timeout > 0 && j.Zap.CrawlTimeout >= j.Zap.Timeout {
		errs = append(errs, errors.New("ZAP_CRAWL_TIMEOUT must be shorter than ZAP_TIMEOUT"))
	}
	if !validImageRef(j.Zap.Image) {
		errs = append(errs, errors.New("ZAP_IMAGE must be an image reference"))
	}
	if v := j.Zap.ScansVolume; !validVolumeName(v) || v == j.UploadsVolume || v == j.Trivy.DBVolume {
		errs = append(errs, errors.New("GATEWAY_SCANS_VOLUME must be a Docker volume name, other than the uploads and vulnerability database volumes"))
	}
	j.Opengrep.Timeout = duration(get, &errs, "OPENGREP_TIMEOUT", "30m", time.Minute, 6*time.Hour)
	j.Opengrep.FileTimeout = duration(get, &errs, "OPENGREP_FILE_TIMEOUT", "30s", time.Second, 10*time.Minute)
	j.Trivy.Timeout = duration(get, &errs, "TRIVY_TIMEOUT", "15m", time.Minute, 6*time.Hour)
	d, err := time.ParseDuration(get("EXTRACT_TIMEOUT", "10m"))
	if err != nil || d < time.Second || d > 2*time.Hour {
		errs = append(errs, errors.New("EXTRACT_TIMEOUT must be a duration between 1s and 2h"))
	}
	j.Extract.Timeout = d
	if u, err := url.Parse(j.ProxyURL); err != nil || u.Scheme != "http" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		errs = append(errs, errors.New("DOCKER_PROXY_URL must be http://host:port"))
	}
	if !validVolumeName(j.UploadsVolume) {
		errs = append(errs, errors.New("UPLOADS_VOLUME must be a Docker volume name"))
	}
	if !validImageRef(j.Extract.Image) {
		errs = append(errs, errors.New("EXTRACT_IMAGE must be an image reference"))
	}
	if !validImageRef(j.Opengrep.Image) {
		errs = append(errs, errors.New("OPENGREP_IMAGE must be an image reference"))
	}
	if !validImageRef(j.Trivy.Image) {
		errs = append(errs, errors.New("TRIVY_IMAGE must be an image reference"))
	}
	if !validVolumeName(j.Trivy.DBVolume) || j.Trivy.DBVolume == j.UploadsVolume {
		errs = append(errs, errors.New("TRIVY_DB_VOLUME must be a Docker volume name, other than the uploads volume"))
	}
	if !strings.HasPrefix(j.Trivy.DBDir, "/") {
		errs = append(errs, errors.New("TRIVY_DB_DIR must be an absolute path"))
	}
	if len(errs) > 0 {
		return Jobs{}, errors.Join(errs...)
	}
	return j, nil
}

// LogValue implements slog.LogValuer.
func (j Jobs) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("proxy_url", j.ProxyURL),
		slog.String("uploads_volume", j.UploadsVolume),
		slog.String("extract_image", j.Extract.Image),
		slog.Duration("extract_timeout", j.Extract.Timeout),
		slog.Int64("extract_memory_bytes", j.Extract.MemoryBytes),
		slog.Int64("extract_nano_cpus", j.Extract.NanoCPUs),
		slog.Int("extract_concurrency", j.Extract.Concurrency),
		slog.Int("scan_concurrency", j.ScanConcurrency),
		slog.String("opengrep_image", j.Opengrep.Image),
		slog.Duration("opengrep_timeout", j.Opengrep.Timeout),
		slog.Int64("opengrep_memory_bytes", j.Opengrep.MemoryBytes),
		slog.Int64("opengrep_nano_cpus", j.Opengrep.NanoCPUs),
		slog.Int("opengrep_max_output_bytes", j.Opengrep.MaxOutputBytes),
		slog.Duration("opengrep_file_timeout", j.Opengrep.FileTimeout),
		slog.Int64("opengrep_max_file_bytes", j.Opengrep.MaxFileBytes),
		slog.String("trivy_image", j.Trivy.Image),
		slog.Duration("trivy_timeout", j.Trivy.Timeout),
		slog.Int64("trivy_memory_bytes", j.Trivy.MemoryBytes),
		slog.Int64("trivy_nano_cpus", j.Trivy.NanoCPUs),
		slog.Int("trivy_max_output_bytes", j.Trivy.MaxOutputBytes),
		slog.String("trivy_db_volume", j.Trivy.DBVolume),
		slog.String("zap_image", j.Zap.Image),
		slog.Duration("zap_timeout", j.Zap.Timeout),
		slog.Duration("zap_crawl_timeout", j.Zap.CrawlTimeout),
		slog.Int64("zap_memory_bytes", j.Zap.MemoryBytes),
		slog.Int64("zap_nano_cpus", j.Zap.NanoCPUs),
		slog.Int("zap_max_output_bytes", j.Zap.MaxOutputBytes),
		slog.Int("zap_concurrency", j.Zap.Concurrency),
		slog.String("gateway_scans_volume", j.Zap.ScansVolume),
	)
}

// duration parses a duration variable within bounds.
func duration(get func(key, def string) string, errs *[]error, key, def string, minimum, maximum time.Duration) time.Duration {
	d, err := time.ParseDuration(get(key, def))
	if err != nil || d < minimum || d > maximum {
		*errs = append(*errs, fmt.Errorf("%s must be a duration between %s and %s", key, minimum, maximum))
		return 0
	}
	return d
}

func zapTimeout(get func(key, def string) string, errs *[]error) time.Duration {
	return duration(get, errs, "ZAP_TIMEOUT", "4h", 5*time.Minute, 24*time.Hour)
}

// Proxy holds the dockerproxy service settings (SEC-12).
type Proxy struct {
	Listen   string
	Socket   string
	LogLevel slog.Level
	// Images jobs may run, compared exactly.
	Images        []string
	UploadsVolume string
	// TrivyDBVolume holds the vulnerability databases (F-005).
	TrivyDBVolume string
	// GatewayScansVolume has the socket of each dynamic scan (F-007).
	GatewayScansVolume string
	MaxMemory          int64
	MaxNanoCPUs        int64
	MaxPids            int64
	MaxLogBytes        int64
}

// LoadProxy reads the DOCKER_PROXY_* variables.
func LoadProxy(getenv func(string) string) (Proxy, error) {
	var errs []error
	get := envGetter(getenv)
	number := numberParser(get, &errs)

	p := Proxy{
		Listen:             get("DOCKER_PROXY_LISTEN", ":2375"),
		Socket:             get("DOCKER_PROXY_SOCKET", "/var/run/docker.sock"),
		UploadsVolume:      get("DOCKER_PROXY_UPLOADS_VOLUME", "whisker_uploads"),
		TrivyDBVolume:      get("DOCKER_PROXY_TRIVY_DB_VOLUME", "whisker_trivy-db"),
		GatewayScansVolume: get("DOCKER_PROXY_GATEWAY_SCANS_VOLUME", "whisker_gateway-scans"),
		MaxMemory:          int64(number("DOCKER_PROXY_MAX_MEMORY_MB", 8192, 64, 1024*1024)) * mib,
		MaxNanoCPUs:        int64(number("DOCKER_PROXY_MAX_CPUS", 4, 1, 256)) * 1e9,
		MaxPids:            int64(number("DOCKER_PROXY_MAX_PIDS", 1536, 16, 65536)),
		MaxLogBytes:        int64(number("DOCKER_PROXY_MAX_LOG_MB", 512, 1, 4096)) * mib,
	}
	if err := p.LogLevel.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, errors.New("LOG_LEVEL must be one of debug, info, warn, error"))
	}
	for _, ref := range strings.Split(get("DOCKER_PROXY_IMAGES", ""), ",") {
		if ref = strings.TrimSpace(ref); ref == "" {
			continue
		}
		if !validImageRef(ref) {
			errs = append(errs, errors.New("DOCKER_PROXY_IMAGES must be a comma-separated list of image references"))
			break
		}
		p.Images = append(p.Images, ref)
	}
	if len(p.Images) == 0 {
		errs = append(errs, errors.New("DOCKER_PROXY_IMAGES is required"))
	}
	if _, err := ProxyHealthURL(p.Listen); err != nil {
		errs = append(errs, err)
	}
	if !strings.HasPrefix(p.Socket, "/") {
		errs = append(errs, errors.New("DOCKER_PROXY_SOCKET must be an absolute path"))
	}
	if !validVolumeName(p.UploadsVolume) {
		errs = append(errs, errors.New("DOCKER_PROXY_UPLOADS_VOLUME must be a Docker volume name"))
	}
	if !validVolumeName(p.TrivyDBVolume) || p.TrivyDBVolume == p.UploadsVolume {
		errs = append(errs, errors.New("DOCKER_PROXY_TRIVY_DB_VOLUME must be a Docker volume name, other than the uploads volume"))
	}
	if v := p.GatewayScansVolume; !validVolumeName(v) || v == p.UploadsVolume || v == p.TrivyDBVolume {
		errs = append(errs, errors.New("DOCKER_PROXY_GATEWAY_SCANS_VOLUME must be a Docker volume name, other than the uploads and vulnerability database volumes"))
	}
	if len(errs) > 0 {
		return Proxy{}, fmt.Errorf("invalid configuration: %w", errors.Join(errs...))
	}
	return p, nil
}

// TrivyDB holds the trivy-db service settings (F-005).
type TrivyDB struct {
	LogLevel slog.Level
	// Dir is where the database volume is mounted.
	Dir string
	// Repositories are the OCI repositories to download from, in order;
	// Trivy's own when empty.
	Repositories  []string
	CheckInterval time.Duration
}

// LoadTrivyDB reads the TRIVY_DB_* variables.
func LoadTrivyDB(getenv func(string) string) (TrivyDB, error) {
	var errs []error
	get := envGetter(getenv)
	t := TrivyDB{
		Dir:           get("TRIVY_DB_DIR", "/var/lib/whisker/trivy-db"),
		CheckInterval: duration(get, &errs, "TRIVY_DB_CHECK_INTERVAL", "6h", 10*time.Minute, 7*24*time.Hour),
	}
	if err := t.LogLevel.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, errors.New("LOG_LEVEL must be one of debug, info, warn, error"))
	}
	if !strings.HasPrefix(t.Dir, "/") {
		errs = append(errs, errors.New("TRIVY_DB_DIR must be an absolute path"))
	}
	for _, ref := range strings.Split(get("TRIVY_DB_REPOSITORY", ""), ",") {
		if ref = strings.TrimSpace(ref); ref == "" {
			continue
		}
		if !validImageRef(ref) {
			errs = append(errs, errors.New("TRIVY_DB_REPOSITORY must be a comma-separated list of OCI repositories"))
			break
		}
		t.Repositories = append(t.Repositories, ref)
	}
	if len(errs) > 0 {
		return TrivyDB{}, fmt.Errorf("invalid configuration: %w", errors.Join(errs...))
	}
	return t, nil
}

// ProxyHealthURL validates the proxy listen address (":port" or a host
// with a port) and returns the URL its container healthcheck pings.
func ProxyHealthURL(listen string) (string, error) {
	invalid := errors.New("DOCKER_PROXY_LISTEN must be :port or host:port")
	_, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return "", invalid
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", invalid
	}
	return "http://127.0.0.1:" + strconv.Itoa(port) + "/_ping", nil
}

func envGetter(getenv func(string) string) func(key, def string) string {
	return func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
}

func numberParser(get func(key, def string) string, errs *[]error) func(key string, def, minimum, maximum int) int {
	return func(key string, def, minimum, maximum int) int {
		n, err := strconv.Atoi(get(key, strconv.Itoa(def)))
		if err != nil || n < minimum || n > maximum {
			*errs = append(*errs, fmt.Errorf("%s must be a whole number between %d and %d", key, minimum, maximum))
			return 0
		}
		return n
	}
}

// validVolumeName follows Docker's rule for volume names.
func validVolumeName(s string) bool {
	if len(s) < 2 || len(s) > 255 {
		return false
	}
	for i, r := range s {
		alnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !alnum && (i == 0 || !strings.ContainsRune("_.-", r)) {
			return false
		}
	}
	return true
}

// validImageRef accepts the characters of an image reference (name, tag,
// digest). The daemon is the authority on the rest.
func validImageRef(s string) bool {
	if s == "" || len(s) > 512 || strings.Contains(s, "..") || strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") || strings.Contains(s, "//") {
		return false
	}
	for _, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-/:@", r)
		if !ok {
			return false
		}
	}
	return true
}
