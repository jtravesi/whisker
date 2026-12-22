// Package uploads stores uploaded source archives (F-003, SEC-13).
//
// The api streams each archive to the uploads volume, checking the size
// limit while it reads and the format from the magic bytes; it never parses
// the archive. Extraction happens later in a sandboxed container
// (internal/archive). Stored files are named after their upload's id. The
// api only removes its own temporary files. Deleting code marks the upload
// (FilesDeletedAt) and keeps its record; the worker's storage sweep removes
// the files of marked uploads and of uploads deleted with their project
// (Sweep).
package uploads

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jtravesi/whisker/backend/internal/archive"
	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

// Status of an upload (F-003).
type Status string

// Upload statuses.
const (
	StatusUploaded   Status = "uploaded"
	StatusExtracting Status = "extracting"
	StatusReady      Status = "ready"
	StatusRejected   Status = "rejected"
)

// Upload is one stored archive.
type Upload struct {
	ID                 uuid.UUID
	ProjectID          uuid.UUID
	FileName           string
	Size               int64
	SHA256             string
	Format             archive.Format
	Status             Status
	RejectReason       *archive.Reason
	UploadedBy         uuid.UUID
	UploadedByUsername string
	CreatedAt          time.Time
	// FilesDeletedAt is set once the code was deleted; the record stays.
	FilesDeletedAt *time.Time
	// Extracted describes the extracted code once Status is ready.
	Extracted *Extracted
}

// Extracted is what an archive held once extracted.
type Extracted struct {
	At      time.Time
	Files   int64
	Bytes   int64
	Skipped archive.Skipped
}

var (
	// ErrTooLarge: the archive is over the size limit. Nothing is kept.
	ErrTooLarge = errors.New("archive is over the size limit")
	// ErrUnsupported: the file is neither a zip nor a tar.gz archive.
	ErrUnsupported = errors.New("not a zip or tar.gz archive")
	// ErrIncomplete: the body ended early (the client went away).
	ErrIncomplete = errors.New("upload did not complete")
	// ErrBusy: too many uploads are being received right now.
	ErrBusy = errors.New("too many uploads in progress")
	// ErrStorageFull: the volume has no room for an archive of the
	// maximum size.
	ErrStorageFull = errors.New("not enough free space for an upload")
	// ErrNotFound: no such upload in this project.
	ErrNotFound = errors.New("upload not found")
	// ErrInvalidFileName: the file name is empty, too long, not UTF-8, or
	// holds a path separator or a control character.
	ErrInvalidFileName = errors.New("invalid file name")
)

// MaxFileNameLength is the longest file name kept, in characters.
const MaxFileNameLength = 255

// validFileName checks the original file name, which is metadata shown in
// the audit log and the UI. The API contract checks most of this already.
func validFileName(name string) bool {
	return name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= MaxFileNameLength &&
		!strings.ContainsAny(name, "/\\") && !archive.UnsafeText(name)
}

const (
	tmpDir = "tmp"
	// UnusedAfter: uploads no scan has used are deleted after this (F-003).
	UnusedAfter = 24 * time.Hour
	// Storage sweep grace periods. An archive is renamed into place just
	// before its row is committed; a temporary file lives at most as long
	// as an upload may take (MaxUploadDuration in httpapi).
	orphanGrace = time.Hour
	tmpGrace    = 3 * time.Hour
)

// Config holds the storage settings the service needs.
type Config struct {
	Dir             string
	MaxArchiveBytes int64
	MaxConcurrent   int
	// CodeRetention: the code a scan used is deleted this long after the
	// scan finishes (F-003, SEC-43). The worker deletes it; the api reports
	// it (CodeSummary).
	CodeRetention time.Duration
}

// Service implements uploads.
type Service struct {
	pool          *pgxpool.Pool
	root          *os.Root
	maxBytes      int64
	codeRetention time.Duration
	// Uploads being received: at most maxConcurrent, one per user, so a
	// few slow uploads cannot hold every slot for MaxUploadDuration.
	mu            sync.Mutex
	maxConcurrent int
	receiving     map[uuid.UUID]bool
	now           func() time.Time
	// freeBytes reports the space available on the volume.
	freeBytes func() (uint64, error)
}

// NewService opens the storage directory. Close releases it.
func NewService(pool *pgxpool.Pool, cfg Config) (*Service, error) {
	if cfg.MaxArchiveBytes <= 0 || cfg.MaxConcurrent <= 0 {
		return nil, errors.New("uploads: limits must be positive")
	}
	root, err := os.OpenRoot(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("open upload directory: %w", err)
	}
	if err := root.Mkdir(tmpDir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		_ = root.Close()
		return nil, fmt.Errorf("create upload temporary directory: %w", err)
	}
	dir := cfg.Dir
	return &Service{
		pool:          pool,
		root:          root,
		maxBytes:      cfg.MaxArchiveBytes,
		codeRetention: cfg.CodeRetention,
		maxConcurrent: cfg.MaxConcurrent,
		receiving:     make(map[uuid.UUID]bool),
		now:           time.Now,
		freeBytes: func() (uint64, error) {
			var st syscall.Statfs_t
			if err := syscall.Statfs(dir, &st); err != nil {
				return 0, err
			}
			return st.Bavail * uint64(st.Bsize), nil //nolint:gosec // block size is positive
		},
	}, nil
}

// Close releases the storage directory.
func (s *Service) Close() error { return s.root.Close() }

func (s *Service) inTx(ctx context.Context, fn func(q *sqlc.Queries) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return fn(sqlc.New(tx))
	})
}

// Create stores the archive read from body for the project. p must be an
// Analyst, Manager or admin, and the project active; both are checked
// before reading and again when the upload is recorded. declaredSize is the
// request's Content-Length, or -1 when unknown: a declared size over the
// limit is refused without reading the body.
func (s *Service) Create(ctx context.Context, p auth.Principal, projectID uuid.UUID, fileName string, declaredSize int64, body io.Reader, meta auth.RequestMeta) (Upload, error) {
	a, err := projects.CheckAccess(ctx, sqlc.New(s.pool), p, projectID)
	if err != nil {
		return Upload{}, err
	}
	if !a.Allows(projects.RoleAnalyst) {
		return Upload{}, projects.ErrForbidden
	}
	if a.Archived {
		return Upload{}, projects.ErrArchived
	}

	if !validFileName(fileName) {
		return Upload{}, ErrInvalidFileName
	}

	inFlight, ok := s.acquire(p.UserID)
	if !ok {
		return Upload{}, ErrBusy
	}
	defer s.release(p.UserID)
	// Room for this upload and every other one being received, each
	// counted at the maximum size: nothing is reserved on disk.
	if free, err := s.freeBytes(); err != nil {
		return Upload{}, fmt.Errorf("check free space: %w", err)
	} else if free/uint64(inFlight) < uint64(s.maxBytes) { //nolint:gosec // both positive
		return Upload{}, ErrStorageFull
	}

	tmp, err := tempName()
	if err != nil {
		return Upload{}, err
	}
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Upload{}, fmt.Errorf("create temporary file: %w", err)
	}
	kept := false
	defer func() {
		_ = f.Close()
		if !kept {
			_ = s.root.Remove(tmp)
		}
	}()

	var (
		format archive.Format
		size   int64
		sum    string
	)
	if declaredSize > s.maxBytes {
		err = ErrTooLarge
	} else {
		format, size, sum, err = s.receive(f, body)
	}
	var reason archive.Reason
	switch {
	case errors.Is(err, ErrTooLarge):
		reason = archive.ReasonTooLarge
	case errors.Is(err, ErrUnsupported):
		reason = archive.ReasonUnsupported
	case err != nil:
		return Upload{}, err
	}
	if reason != "" {
		ev := projects.AuditEvent(p, a, audit.ActionUploadRejected, meta, map[string]any{"file_name": fileName})
		ev.Success, ev.Reason = false, string(reason)
		if auditErr := audit.Record(ctx, sqlc.New(s.pool), s.now(), ev); auditErr != nil {
			return Upload{}, auditErr
		}
		return Upload{}, err
	}
	if err := f.Sync(); err != nil {
		return Upload{}, writeError("sync upload", err)
	}
	if err := f.Close(); err != nil {
		return Upload{}, writeError("close upload", err)
	}

	id := uuid.New()
	var row sqlc.CodeUpload
	err = s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleAnalyst)
		if err != nil {
			return err
		}
		if a.Archived {
			return projects.ErrArchived
		}
		now := s.now()
		row, err = q.CreateCodeUpload(ctx, sqlc.CreateCodeUploadParams{
			ID: id, ProjectID: projectID, FileName: fileName, SizeBytes: size,
			Sha256: sum, Format: string(format), UploadedBy: p.UserID, Now: now,
		})
		if err != nil {
			return err
		}
		ev := projects.AuditEvent(p, a, audit.ActionCodeUploaded, meta, map[string]any{
			"upload_id": id.String(), "file_name": fileName, "size": size, "sha256": sum,
		})
		if err := audit.Record(ctx, q, now, ev); err != nil {
			return err
		}
		// Last step before commit, made durable first. If the commit then
		// fails (or its outcome is unknown) the file stays: the storage
		// sweep removes it only if no row was committed.
		if err := s.root.Rename(tmp, id.String()); err != nil {
			return fmt.Errorf("store upload: %w", err)
		}
		kept = true
		return s.syncDir()
	})
	if err != nil {
		return Upload{}, err
	}
	return fromRow(row, p.Username), nil
}

// receive copies body into f, hashing it and checking the size limit and
// the magic bytes. It stops reading as soon as the format is wrong or the
// limit is passed.
func (s *Service) receive(f io.Writer, body io.Reader) (archive.Format, int64, string, error) {
	header := make([]byte, archive.HeaderLen)
	n, err := io.ReadFull(body, header)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", 0, "", bodyError(err)
	}
	format, ok := archive.Detect(header[:n])
	if !ok {
		return "", 0, "", ErrUnsupported
	}
	h := sha256.New()
	w := io.MultiWriter(f, h)
	if _, err := w.Write(header[:n]); err != nil {
		return "", 0, "", fmt.Errorf("write upload: %w", err)
	}
	copied, err := io.Copy(w, io.LimitReader(body, s.maxBytes-int64(n)+1))
	size := int64(n) + copied
	if err != nil {
		return "", 0, "", bodyError(err)
	}
	if size > s.maxBytes {
		return "", 0, "", ErrTooLarge
	}
	return format, size, hex.EncodeToString(h.Sum(nil)), nil
}

// bodyError classifies a failure while copying the body: the HTTP body
// limit, a client that went away, or a local write failure.
func bodyError(err error) error {
	var tooLarge *http.MaxBytesError
	var pathErr *os.PathError
	switch {
	case errors.As(err, &tooLarge):
		return ErrTooLarge
	case errors.As(err, &pathErr):
		return writeError("write upload", err)
	default:
		return fmt.Errorf("%w: %w", ErrIncomplete, err)
	}
}

// writeError reports a local write failure; a full volume is ErrStorageFull.
func writeError(what string, err error) error {
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		return fmt.Errorf("%w: %s: %w", ErrStorageFull, what, err)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// acquire takes a receiving slot for user and returns how many uploads are
// being received, this one included. It fails when every slot is taken or
// user is already uploading.
func (s *Service) acquire(user uuid.UUID) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.receiving[user] || len(s.receiving) >= s.maxConcurrent {
		return 0, false
	}
	s.receiving[user] = true
	return len(s.receiving), true
}

func (s *Service) release(user uuid.UUID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.receiving, user)
}

// syncDir makes renames in the upload directory durable.
func (s *Service) syncDir() error {
	d, err := s.root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync upload directory: %w", err)
	}
	return nil
}

func tempName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return tmpDir + "/" + hex.EncodeToString(b) + ".part", nil
}

func fromRow(r sqlc.CodeUpload, username string) Upload {
	u := Upload{
		ID: r.ID, ProjectID: r.ProjectID, FileName: r.FileName, Size: r.SizeBytes, SHA256: r.Sha256,
		Format: archive.Format(r.Format), Status: Status(r.Status), UploadedBy: r.UploadedBy,
		UploadedByUsername: username, CreatedAt: r.CreatedAt, FilesDeletedAt: r.FilesDeletedAt,
	}
	if r.RejectReason != nil {
		reason := archive.Reason(*r.RejectReason)
		u.RejectReason = &reason
	}
	// The table's check keeps these set together.
	if r.ExtractedAt != nil && r.ExtractedFiles != nil && r.ExtractedBytes != nil &&
		r.SkippedSymlinks != nil && r.SkippedHardlinks != nil && r.SkippedSpecial != nil {
		u.Extracted = &Extracted{
			At: *r.ExtractedAt, Files: int64(*r.ExtractedFiles), Bytes: *r.ExtractedBytes,
			Skipped: archive.Skipped{
				Symlinks: int(*r.SkippedSymlinks), Hardlinks: int(*r.SkippedHardlinks), Special: int(*r.SkippedSpecial),
			},
		}
	}
	return u
}

// viewer checks again that p may read the project.
func (s *Service) viewer(ctx context.Context, q *sqlc.Queries, p auth.Principal, projectID uuid.UUID) error {
	a, err := projects.CheckAccess(ctx, q, p, projectID)
	if err != nil {
		return err
	}
	if !a.Allows(projects.RoleViewer) {
		return projects.ErrForbidden
	}
	return nil
}

// List returns a page of the project's uploads, newest first, and how many
// there are.
func (s *Service) List(ctx context.Context, p auth.Principal, projectID uuid.UUID, limit, offset int32) ([]Upload, int64, error) {
	q := sqlc.New(s.pool)
	if err := s.viewer(ctx, q, p, projectID); err != nil {
		return nil, 0, err
	}
	rows, err := q.ListCodeUploads(ctx, sqlc.ListCodeUploadsParams{ProjectID: projectID, Lim: limit, Off: offset})
	if err != nil {
		return nil, 0, err
	}
	total, err := q.CountCodeUploads(ctx, projectID)
	if err != nil {
		return nil, 0, err
	}
	out := make([]Upload, 0, len(rows))
	for _, r := range rows {
		out = append(out, fromRow(r.CodeUpload, r.UploadedByUsername))
	}
	return out, total, nil
}

// Get returns one upload of the project.
func (s *Service) Get(ctx context.Context, p auth.Principal, projectID, id uuid.UUID) (Upload, error) {
	q := sqlc.New(s.pool)
	if err := s.viewer(ctx, q, p, projectID); err != nil {
		return Upload{}, err
	}
	r, err := q.GetCodeUpload(ctx, sqlc.GetCodeUploadParams{ProjectID: projectID, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return Upload{}, ErrNotFound
	}
	if err != nil {
		return Upload{}, err
	}
	return fromRow(r.CodeUpload, r.UploadedByUsername), nil
}

// CodeSummary is the project's stored code and the upload limits.
type CodeSummary struct {
	// Archives uploads whose files are still stored.
	Archives int64
	// Bytes their total archive size.
	Bytes           int64
	RetentionDays   int
	MaxArchiveBytes int64
}

// CodeSummary reports how much code the project keeps. Viewers may read it,
// on archived projects too.
func (s *Service) CodeSummary(ctx context.Context, p auth.Principal, projectID uuid.UUID) (CodeSummary, error) {
	q := sqlc.New(s.pool)
	if err := s.viewer(ctx, q, p, projectID); err != nil {
		return CodeSummary{}, err
	}
	r, err := q.StoredCodeSummary(ctx, projectID)
	if err != nil {
		return CodeSummary{}, err
	}
	return CodeSummary{
		Archives: r.Archives, Bytes: r.Bytes,
		RetentionDays: int(s.codeRetention / (24 * time.Hour)), MaxArchiveBytes: s.maxBytes,
	}, nil
}

// DeletedCode is what DeleteProjectCode did.
type DeletedCode struct {
	// Deleted uploads whose code was deleted.
	Deleted int64
	// InUse uploads whose code was kept because a queued or running scan
	// uses it (F-003).
	InUse int64
}

// DeleteProjectCode deletes the code of the project's uploads, except the
// code a queued or running scan uses. The records stay, marked. p must be
// a Manager or admin; archived projects are allowed ("at any time", F-003).
// The worker's storage sweep removes the files. Launching a scan takes the
// same project lock, so no scan starts using code while it is deleted.
func (s *Service) DeleteProjectCode(ctx context.Context, p auth.Principal, projectID uuid.UUID, meta auth.RequestMeta) (DeletedCode, error) {
	var out DeletedCode
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		a, err := projects.LockFor(ctx, q, p, projectID, projects.RoleManager)
		if err != nil {
			return err
		}
		now := s.now()
		if out.Deleted, err = q.DeleteProjectCode(ctx, sqlc.DeleteProjectCodeParams{ProjectID: projectID, Now: now}); err != nil {
			return err
		}
		if out.InUse, err = q.CountCodeInUse(ctx, projectID); err != nil || out.Deleted == 0 {
			return err
		}
		ev := projects.AuditEvent(p, a, audit.ActionCodeDeleted, meta, map[string]any{"uploads": out.Deleted, "via": "manager"})
		return audit.Record(ctx, q, now, ev)
	})
	return out, err
}
