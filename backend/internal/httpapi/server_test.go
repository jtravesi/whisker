package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newTestRouter(t *testing.T, srv StrictServerInterface) (http.Handler, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	h, err := NewRouter(logger, srv, &fakeAuth{}, RouterConfig{Projects: &fakeProjects{}})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	return h, &logs
}

func do(h http.Handler, method, target string, body io.Reader) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), method, target, body))
	return rec
}

func assertSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	want := map[string]string{
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
}

func TestGetHealth(t *testing.T) {
	h, _ := newTestRouter(t, NewServer(&fakeAuth{}, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil))
	rec := do(h, http.MethodGet, "/api/v1/health", nil)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if len(body) != 1 || body["status"] != "ok" {
		t.Errorf("body = %v, want {\"status\":\"ok\"}", body)
	}
	assertSecurityHeaders(t, rec)
}

func TestUnknownRouteAndMethod(t *testing.T) {
	h, _ := newTestRouter(t, NewServer(&fakeAuth{}, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil))
	cases := []struct {
		method, path string
		status       int
		msg          string
	}{
		{http.MethodGet, "/api/v1/nope", http.StatusNotFound, "not found"},
		{http.MethodPost, "/api/v1/health", http.StatusMethodNotAllowed, "method not allowed"},
	}
	for _, c := range cases {
		rec := do(h, c.method, c.path, nil)
		if rec.Code != c.status {
			t.Errorf("%s %s: status = %d, want %d", c.method, c.path, rec.Code, c.status)
		}
		if !strings.Contains(rec.Body.String(), c.msg) {
			t.Errorf("%s %s: body = %q, want %q", c.method, c.path, rec.Body.String(), c.msg)
		}
		assertSecurityHeaders(t, rec)
	}
}

type failingServer struct{ *Server }

func (failingServer) GetHealth(context.Context, GetHealthRequestObject) (GetHealthResponseObject, error) {
	return nil, errInternalDetail
}

var errInternalDetail = &detailError{"db password=hunter2 at 10.0.0.1"}

type detailError struct{ s string }

func (e *detailError) Error() string { return e.s }

func TestHandlerErrorIsGeneric(t *testing.T) {
	h, logs := newTestRouter(t, failingServer{NewServer(&fakeAuth{}, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil)})
	rec := do(h, http.MethodGet, "/api/v1/health", nil)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "hunter2") {
		t.Errorf("response leaks internal error: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "internal error") {
		t.Errorf("body = %q, want generic message", rec.Body.String())
	}
	if !strings.Contains(logs.String(), "request failed") {
		t.Errorf("error not logged: %s", logs.String())
	}
}

type panickingServer struct{ *Server }

func (panickingServer) GetHealth(context.Context, GetHealthRequestObject) (GetHealthResponseObject, error) {
	panic("boom")
}

func TestPanicIsRecovered(t *testing.T) {
	h, logs := newTestRouter(t, panickingServer{NewServer(&fakeAuth{}, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil)})
	rec := do(h, http.MethodGet, "/api/v1/health", nil)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "boom") {
		t.Errorf("response leaks panic value: %s", rec.Body.String())
	}
	if !strings.Contains(logs.String(), "panic serving request") {
		t.Errorf("panic not logged: %s", logs.String())
	}
}

func TestBodyLimit(t *testing.T) {
	h, _ := newTestRouter(t, NewServer(&fakeAuth{}, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil))
	big := strings.NewReader(strings.Repeat("a", maxRequestBody+1))
	rec := do(h, http.MethodGet, "/api/v1/health", big)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
}

func TestAccessLogOmitsQueryString(t *testing.T) {
	h, logs := newTestRouter(t, NewServer(&fakeAuth{}, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil))
	do(h, http.MethodGet, "/api/v1/health?token=abc123", nil)
	if strings.Contains(logs.String(), "abc123") {
		t.Errorf("access log contains the query string: %s", logs.String())
	}
	if !strings.Contains(logs.String(), `"path":"/api/v1/health"`) {
		t.Errorf("access log missing path: %s", logs.String())
	}
}

func TestRequestIDIsServerGenerated(t *testing.T) {
	h, logs := newTestRouter(t, NewServer(&fakeAuth{}, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil))
	rec := httptest.NewRecorder()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/health", nil)
	req.Header.Set("X-Request-Id", "forged-id")
	h.ServeHTTP(rec, req)

	id := rec.Header().Get("X-Request-Id")
	if len(id) != 32 || id == "forged-id" {
		t.Errorf("X-Request-Id = %q, want a 32-char server-generated ID", id)
	}
	if strings.Contains(logs.String(), "forged-id") {
		t.Errorf("client request ID reached the logs: %s", logs.String())
	}
	if !strings.Contains(logs.String(), id) {
		t.Errorf("logs do not carry the generated request ID: %s", logs.String())
	}
}

func TestRequestErrorHandlerMapsBodyLimitTo413(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := requestErrorHandler(logger)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/", nil)

	rec := httptest.NewRecorder()
	handler(rec, req, &http.MaxBytesError{Limit: maxRequestBody})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("MaxBytesError: status = %d, want 413", rec.Code)
	}

	rec = httptest.NewRecorder()
	handler(rec, req, io.ErrUnexpectedEOF)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("other error: status = %d, want 400", rec.Code)
	}
}

type partialPanicServer struct{ *Server }

func (partialPanicServer) GetHealth(context.Context, GetHealthRequestObject) (GetHealthResponseObject, error) {
	return partialThenPanic{}, nil
}

type partialThenPanic struct{}

func (partialThenPanic) VisitGetHealthResponse(w http.ResponseWriter) error {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"partial":`))
	panic("mid-stream")
}

func TestPanicAfterResponseStartedDoesNotAppendError(t *testing.T) {
	h, logs := newTestRouter(t, partialPanicServer{NewServer(&fakeAuth{}, nil, &fakeProjects{}, nil, nil, nil, nil, nil, nil, nil)})
	rec := do(h, http.MethodGet, "/api/v1/health", nil)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want the 200 already sent", rec.Code)
	}
	if body := rec.Body.String(); body != `{"partial":` {
		t.Errorf("body = %q, want only the partial output", body)
	}
	if !strings.Contains(logs.String(), `"response_started":true`) {
		t.Errorf("panic not logged as mid-response: %s", logs.String())
	}
}
