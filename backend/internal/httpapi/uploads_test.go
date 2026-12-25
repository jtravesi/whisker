package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/archive"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/uploads"
)

// fakeUploads implements UploadService for HTTP tests. Create reads the
// whole body and records what it saw.
type fakeUploads struct {
	mu       sync.Mutex
	err      error // returned by every method when set
	got      []byte
	readErr  error
	declared int64
	// onCreate runs when Create is called, before reading the body.
	onCreate func()
}

func cannedUpload(projectID uuid.UUID) uploads.Upload {
	reason := archive.ReasonUnsafePaths
	return uploads.Upload{
		ID: uuid.New(), ProjectID: projectID, FileName: "app.zip", Size: 1234,
		SHA256: strings.Repeat("ab", 32), Format: archive.FormatZip, Status: uploads.StatusRejected,
		RejectReason: &reason, UploadedBy: uuid.New(), UploadedByUsername: "lsanz", CreatedAt: time.Now(),
	}
}

func (f *fakeUploads) Create(_ context.Context, _ auth.Principal, projectID uuid.UUID, _ string, declared int64, body io.Reader, _ auth.RequestMeta) (uploads.Upload, error) {
	if f.onCreate != nil {
		f.onCreate()
	}
	got, readErr := io.ReadAll(body)
	f.mu.Lock()
	f.got, f.readErr, f.declared = got, readErr, declared
	f.mu.Unlock()
	return cannedUpload(projectID), f.err
}

func (f *fakeUploads) List(_ context.Context, _ auth.Principal, projectID uuid.UUID, _, _ int32) ([]uploads.Upload, int64, error) {
	return []uploads.Upload{cannedUpload(projectID)}, 1, f.err
}

func (f *fakeUploads) Get(_ context.Context, _ auth.Principal, projectID, _ uuid.UUID) (uploads.Upload, error) {
	return cannedUpload(projectID), f.err
}

func (f *fakeUploads) DeleteProjectCode(context.Context, auth.Principal, uuid.UUID, auth.RequestMeta) (uploads.DeletedCode, error) {
	return uploads.DeletedCode{Deleted: 2, InUse: 1}, f.err
}

func (f *fakeUploads) CodeSummary(context.Context, auth.Principal, uuid.UUID) (uploads.CodeSummary, error) {
	return uploads.CodeSummary{Archives: 6, Bytes: 1 << 30, RetentionDays: 30, MaxArchiveBytes: 500 << 20}, f.err
}

// countingReader counts the bytes read from it.
type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func (w *projectWorld) uploadRequest(as string, body io.Reader, length int64) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"/api/v1/projects/"+w.project.String()+"/uploads?filename=app.zip", body)
	req.Host = "whisker.test"
	req.ContentLength = length
	req.Header.Set("Content-Type", "application/octet-stream")
	for _, o := range w.as(as) {
		o(req)
	}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	return rec
}

func TestUploadStreamsBodyPastTheDefaultLimit(t *testing.T) {
	w := newProjectWorldWith(t, 4<<20)
	data := append([]byte("PK\x03\x04"), bytes.Repeat([]byte("x"), 2<<20)...)
	body := &countingReader{r: bytes.NewReader(data)}
	// Nothing may read the body before the handler: kin-openapi would
	// otherwise buffer a binary body whole.
	w.fu.onCreate = func() {
		if body.n != 0 {
			t.Errorf("%d bytes read before the handler", body.n)
		}
	}
	rec := w.uploadRequest("analyst", body, int64(len(data)))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	if !bytes.Equal(w.fu.got, data) || w.fu.readErr != nil || w.fu.declared != int64(len(data)) {
		t.Errorf("handler saw %d bytes (declared %d), err %v", len(w.fu.got), w.fu.declared, w.fu.readErr)
	}
	var u CodeUpload
	if err := json.Unmarshal(rec.Body.Bytes(), &u); err != nil || u.UploadedBy.Username != "lsanz" ||
		u.RejectReason == nil || *u.RejectReason != CodeUploadRejectReasonUnsafePaths || u.Format != Zip {
		t.Errorf("response = %+v, %v", u, err)
	}

	// Other operations keep the 1 MiB default.
	big := `{"description":"` + strings.Repeat("x", 2<<20) + `"}`
	if rec := serve(w.h, http.MethodPatch, "/api/v1/projects/"+w.project.String(), big, w.as("manager")...); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("PATCH with 2 MiB: %d, want 413", rec.Code)
	}
}

func TestUploadBodyLimit(t *testing.T) {
	w := newProjectWorldWith(t, 1<<20)
	data := append([]byte("PK\x03\x04"), make([]byte, 2<<20)...)

	// Chunked: the handler's reads stop at the limit.
	rec := w.uploadRequest("analyst", bytes.NewReader(data), -1)
	var mbe *http.MaxBytesError
	if !errors.As(w.fu.readErr, &mbe) || len(w.fu.got) > 1<<20 || w.fu.declared != -1 {
		t.Errorf("chunked: read %d bytes, err %v, declared %d", len(w.fu.got), w.fu.readErr, w.fu.declared)
	}
	_ = rec

	// A declared size over the limit reaches the service, which refuses
	// it (and audits it) without reading.
	w.fu.err = uploads.ErrTooLarge
	rec = w.uploadRequest("analyst", bytes.NewReader(data), int64(len(data)))
	if rec.Code != http.StatusRequestEntityTooLarge || errorCode(t, rec) != "too_large" || w.fu.declared != int64(len(data)) {
		t.Errorf("declared too large: %d %q (declared %d)", rec.Code, errorCode(t, rec), w.fu.declared)
	}
}

func TestUploadParametersAreValidated(t *testing.T) {
	w := newProjectWorld(t)
	base := "/api/v1/projects/" + w.project.String() + "/uploads"
	for _, q := range []string{"", "?filename=", "?filename=a%2Fb.zip", "?filename=a%5Cb.zip", "?filename=a%00b.zip",
		"?filename=a%0Ab.zip", "?filename=" + strings.Repeat("a", 256)} {
		if rec := serve(w.h, http.MethodPost, base+q, "PK\x03\x04", w.as("analyst")...); rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s: %d, want 400", q, rec.Code)
		}
	}
	for _, q := range []string{"?limit=0", "?limit=101", "?offset=-1"} {
		if rec := serve(w.h, http.MethodGet, base+q, "", w.as("viewer")...); rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s: %d, want 400", q, rec.Code)
		}
	}
	if rec := serve(w.h, http.MethodGet, base+"?limit=10&offset=5", "", w.as("viewer")...); rec.Code != http.StatusOK {
		t.Errorf("GET with paging: %d %s", rec.Code, rec.Body)
	}
}

// The body is skipped by validation only for the operation whose spec body
// is binary, chosen by route: a JSON operation sent as octet-stream is
// still checked.
func TestJSONBodySentAsOctetStreamIsStillValidated(t *testing.T) {
	w := newProjectWorld(t)
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPatch,
		"/api/v1/projects/"+w.project.String(), strings.NewReader(`{"cvss_version":"2.0"}`))
	req.Host = "whisker.test"
	req.Header.Set("Content-Type", "application/octet-stream")
	for _, o := range w.as("manager") {
		o(req)
	}
	rec := httptest.NewRecorder()
	w.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rec.Code)
	}
}

func TestUploadErrorsMapToContractCodes(t *testing.T) {
	w := newProjectWorld(t)
	cases := []struct {
		err    error
		status int
		code   string
	}{
		{projects.ErrNotFound, 404, "not found"},
		{uploads.ErrNotFound, 404, "not found"},
		{projects.ErrForbidden, 403, "forbidden"},
		{projects.ErrArchived, 409, "archived"},
		{uploads.ErrUnsupported, 400, "unsupported_archive"},
		{fmt.Errorf("%w: reset", uploads.ErrIncomplete), 400, "invalid request"},
		{uploads.ErrTooLarge, 413, "too_large"},
		{uploads.ErrBusy, 429, "busy"},
		{uploads.ErrStorageFull, 503, "storage_full"},
		{errors.New("disk on fire"), 500, "internal error"},
	}
	for _, c := range cases {
		w.fu.err = c.err
		rec := w.uploadRequest("analyst", strings.NewReader("PK\x03\x04"), 4)
		if rec.Code != c.status || errorCode(t, rec) != c.code {
			t.Errorf("%v: %d %q, want %d %q", c.err, rec.Code, errorCode(t, rec), c.status, c.code)
		}
	}
	w.fu.err = uploads.ErrNotFound
	if rec := serve(w.h, http.MethodGet, "/api/v1/projects/"+w.project.String()+"/uploads/"+uuid.NewString(), "", w.as("viewer")...); rec.Code != 404 {
		t.Errorf("get unknown upload: %d", rec.Code)
	}
}

func TestDeleteProjectCodeShape(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodDelete, "/api/v1/projects/"+w.project.String()+"/uploads", "", w.as("manager")...)
	var out DeletedCode
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Deleted != 2 || out.InUse != 1 {
		t.Errorf("delete: %d %s", rec.Code, rec.Body)
	}
	rec = serve(w.h, http.MethodGet, "/api/v1/projects/"+w.project.String()+"/uploads", "", w.as("viewer")...)
	var list CodeUploadList
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &list) != nil || list.Total != 1 || len(list.Uploads) != 1 {
		t.Errorf("list: %d %s", rec.Code, rec.Body)
	}
}

func TestProjectCodeShape(t *testing.T) {
	w := newProjectWorld(t)
	rec := serve(w.h, http.MethodGet, "/api/v1/projects/"+w.project.String()+"/code", "", w.as("viewer")...)
	var out ProjectCode
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil ||
		out != (ProjectCode{Archives: 6, Bytes: 1 << 30, RetentionDays: 30, MaxArchiveBytes: 500 << 20}) {
		t.Errorf("code: %d %s", rec.Code, rec.Body)
	}
	w.fu.err = projects.ErrNotFound
	if rec := serve(w.h, http.MethodGet, "/api/v1/projects/"+w.project.String()+"/code", "", w.as("viewer")...); rec.Code != 404 {
		t.Errorf("unknown project: %d", rec.Code)
	}
}

func TestUploadDeadlinesAreSetOnTheConnection(t *testing.T) {
	// Behind a real server, a body that arrives slower than ReadTimeout
	// but faster than the idle timeout is accepted.
	w := newProjectWorldWith(t, 1<<20)
	srv := httptest.NewUnstartedServer(w.h)
	srv.Config.ReadTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()

	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("PK\x03\x04"))
		for range 5 {
			time.Sleep(100 * time.Millisecond)
			_, _ = pw.Write([]byte("more data"))
		}
		_ = pw.Close()
	}()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/api/v1/projects/"+w.project.String()+"/uploads?filename=app.zip", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "whisker.test"
	req.Header.Set("Content-Type", "application/octet-stream")
	for _, o := range w.as("analyst") {
		o(req)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("upload slower than ReadTimeout failed: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusCreated || w.fu.readErr != nil || len(w.fu.got) != 4+5*len("more data") {
		t.Errorf("status %d, read %d bytes, err %v", res.StatusCode, len(w.fu.got), w.fu.readErr)
	}
}

func TestCodeUploadExtractedShape(t *testing.T) {
	u := cannedUpload(uuid.New())
	b, err := json.Marshal(toCodeUpload(u))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"extracted"`) {
		t.Fatalf("extracted present on a rejected upload: %s", b)
	}

	u.Status, u.RejectReason = uploads.StatusReady, nil
	u.Extracted = &uploads.Extracted{At: time.Now(), Files: 238, Bytes: 2048, Skipped: archive.Skipped{Symlinks: 2, Hardlinks: 1, Special: 3}}
	b, err = json.Marshal(toCodeUpload(u))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Status    string `json:"status"`
		Extracted struct {
			Files, Bytes int64
			Skipped      map[string]int64
		} `json:"extracted"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.Status != "ready" || got.Extracted.Files != 238 || got.Extracted.Bytes != 2048 ||
		got.Extracted.Skipped["symlinks"] != 2 || got.Extracted.Skipped["hardlinks"] != 1 || got.Extracted.Skipped["special"] != 3 {
		t.Fatalf("got %s", b)
	}
}
