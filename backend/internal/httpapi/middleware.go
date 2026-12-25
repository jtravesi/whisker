package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"
)

// securityHeaders sets the headers every API response carries (SEC-50).
// The web container adds the page-level CSP; API responses are JSON and
// must never be rendered or framed.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// requestID assigns every request a server-generated ID. Incoming
// X-Request-Id headers are ignored so clients cannot inject or forge log
// correlation data (SEC-61). The ID is returned in the response header.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 16)
		_, _ = rand.Read(b) // crypto/rand.Read never fails (Go 1.24+)
		id := hex.EncodeToString(b)
		w.Header().Set("X-Request-Id", id)
		ctx := context.WithValue(r.Context(), chimw.RequestIDKey, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// limitBody caps the request body size.
func limitBody(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > limit {
				writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			next.ServeHTTP(w, r)
		})
	}
}

// Upload streaming (F-003). The server's ReadTimeout and WriteTimeout fit
// ordinary requests and would cut an upload of hundreds of megabytes, so
// the upload endpoint gets a read deadline that moves with every read
// (a stalled client is dropped after uploadIdleTimeout) and an overall
// cap.
const (
	uploadIdleTimeout = 60 * time.Second
	// MaxUploadDuration is the longest an upload may take.
	MaxUploadDuration = 2 * time.Hour
)

// uploadPath is the code upload operation (POST only). Matching the path
// here, before routing, is safe: the upload handler applies the same limit
// to what it reads, and any other operation keeps the default limit.
var uploadPath = regexp.MustCompile(`^/api/v1/projects/[^/]+/uploads$`)

// testUserPath is where test users are added and edited (F-008), and
// maxTestUserBody has room for a recorded script of 1 MB inside JSON.
var testUserPath = regexp.MustCompile(`^/api/v1/projects/[^/]+/targets/[^/]+/test-users(/[^/]+)?$`)

const maxTestUserBody = 2 << 20

type declaredSizeKey struct{}

// declaredSize returns the upload's Content-Length, or -1 when the client
// did not send one.
func declaredSize(ctx context.Context) int64 {
	if n, ok := ctx.Value(declaredSizeKey{}).(int64); ok {
		return n
	}
	return -1
}

// bodyLimits caps request bodies: the upload endpoint at maxUpload, with
// streaming deadlines, test users at maxTestUserBody, and everything else at
// limit.
func bodyLimits(limit, maxUpload int64) func(http.Handler) http.Handler {
	def := limitBody(limit)
	return func(next http.Handler) http.Handler {
		capped, testUsers := def(next), limitBody(maxTestUserBody)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Method == http.MethodPost || r.Method == http.MethodPut) && testUserPath.MatchString(r.URL.Path) {
				testUsers.ServeHTTP(w, r)
				return
			}
			if r.Method != http.MethodPost || !uploadPath.MatchString(r.URL.Path) {
				capped.ServeHTTP(w, r)
				return
			}
			// No Content-Length check here: the upload service refuses a
			// declared size over the limit itself, so it is audited (F-003).
			rc := http.NewResponseController(w)
			end := time.Now().Add(MaxUploadDuration)
			_ = rc.SetWriteDeadline(end.Add(uploadIdleTimeout))
			r.Body = http.MaxBytesReader(w, &deadlineReader{rc: rc, r: r.Body, end: end}, maxUpload)
			ctx := context.WithValue(r.Context(), declaredSizeKey{}, r.ContentLength)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// deadlineReader moves the connection's read deadline forward on every
// read, never past end.
type deadlineReader struct {
	rc  *http.ResponseController
	r   io.ReadCloser
	end time.Time
}

func (d *deadlineReader) Read(p []byte) (int, error) {
	// Unsupported only on writers that are not a real connection (tests).
	deadline := time.Now().Add(uploadIdleTimeout)
	if deadline.After(d.end) {
		deadline = d.end
	}
	_ = d.rc.SetReadDeadline(deadline)
	return d.r.Read(p)
}

func (d *deadlineReader) Close() error { return d.r.Close() }

// recoverer turns panics into a generic 500 and logs the cause. If the
// handler already started the response, nothing more is written: mixing a
// partial body with an error body would corrupt it.
func recoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
			defer func() {
				rec := recover()
				if rec == nil {
					return
				}
				if rec == http.ErrAbortHandler { //nolint:errorlint // sentinel compared by identity, as net/http does
					panic(rec)
				}
				started := ww.Status() != 0 || ww.BytesWritten() > 0
				logger.ErrorContext(r.Context(), "panic serving request",
					"request_id", chimw.GetReqID(r.Context()), "panic", rec, "response_started", started)
				if !started {
					writeError(ww, http.StatusInternalServerError, "internal error")
				}
			}()
			next.ServeHTTP(ww, r)
		})
	}
}

// accessLog writes one structured line per request. Query strings are left
// out: they may carry tokens or other user data (SEC-61).
func accessLog(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)
			status := ww.Status()
			if status == 0 {
				status = http.StatusOK // net/http sends 200 when the handler writes nothing
			}
			logger.InfoContext(r.Context(), "http request",
				"request_id", chimw.GetReqID(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"status", status,
				"bytes", ww.BytesWritten(),
				"duration", time.Since(start),
			)
		})
	}
}
