package uploads

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/audit"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// PurgeUnused deletes the code of uploads that no scan used within
// UnusedAfter (F-003), with one audit entry per project. It returns how
// many were deleted. The records stay; the files go with the next Sweep.
func (s *Service) PurgeUnused(ctx context.Context) (int64, error) {
	return s.purge(ctx, func(q *sqlc.Queries, now time.Time) ([]purged, error) {
		rows, err := q.DeleteUnusedCode(ctx, sqlc.DeleteUnusedCodeParams{Now: now, Before: now.Add(-UnusedAfter)})
		out := make([]purged, 0, len(rows))
		for _, r := range rows {
			out = append(out, purged(r))
		}
		return out, err
	})
}

// PurgeExpired deletes the code of uploads whose scan finished more than
// the configured retention ago (F-003, SEC-43), with one audit entry per
// project. Findings and their snippets are kept.
func (s *Service) PurgeExpired(ctx context.Context) (int64, error) {
	if s.codeRetention <= 0 {
		return 0, errors.New("uploads: code retention is not set")
	}
	return s.purge(ctx, func(q *sqlc.Queries, now time.Time) ([]purged, error) {
		rows, err := q.DeleteExpiredCode(ctx, sqlc.DeleteExpiredCodeParams{Now: now, Before: now.Add(-s.codeRetention)})
		out := make([]purged, 0, len(rows))
		for _, r := range rows {
			out = append(out, purged(r))
		}
		return out, err
	})
}

// purged counts the uploads whose code a purge deleted in one project.
type purged struct {
	ProjectID   uuid.UUID
	ProjectName string
	Uploads     int64
}

func (s *Service) purge(ctx context.Context, del func(q *sqlc.Queries, now time.Time) ([]purged, error)) (int64, error) {
	var total int64
	err := s.inTx(ctx, func(q *sqlc.Queries) error {
		now := s.now()
		rows, err := del(q, now)
		if err != nil {
			return err
		}
		for _, r := range rows {
			total += r.Uploads
			err := audit.Record(ctx, q, now, audit.Event{
				Action: audit.ActionCodeDeleted, Project: &r.ProjectID, Success: true,
				Details: map[string]any{"project_name": r.ProjectName, "uploads": r.Uploads, "via": "retention"},
			})
			if err != nil {
				return err
			}
		}
		return nil
	})
	return total, err
}

// sweepBatch bounds the ids looked up in one query.
const sweepBatch = 1000

// Sweep removes stored archives whose code was deleted (by a Manager or by
// retention), whose row is gone (deleted with its project, or never
// committed), and abandoned temporary files. A file without a row is left
// alone while it is recent: an archive is renamed into place just before
// its row is committed. Names it does not recognise are logged and kept.
func (s *Service) Sweep(ctx context.Context, logger *slog.Logger) (int, error) {
	now := s.now()
	removed := 0
	entries, err := fs.ReadDir(s.root.FS(), ".")
	if err != nil {
		return 0, err
	}
	candidates := make(map[uuid.UUID]fs.DirEntry)
	for _, e := range entries {
		if e.Name() == tmpDir && e.IsDir() {
			continue
		}
		id, err := uuid.Parse(e.Name())
		if err != nil || id.String() != e.Name() || !e.Type().IsRegular() {
			logger.WarnContext(ctx, "unexpected entry in the upload directory", "name", e.Name())
			continue
		}
		candidates[id] = e
	}

	ids := make([]uuid.UUID, 0, len(candidates))
	for id := range candidates {
		ids = append(ids, id)
	}
	q := sqlc.New(s.pool)
	deleted := make(map[uuid.UUID]bool)
	for start := 0; start < len(ids); start += sweepBatch {
		batch := ids[start:min(start+sweepBatch, len(ids))]
		states, err := q.CodeUploadFileStates(ctx, batch)
		if err != nil {
			return removed, err
		}
		for _, st := range states {
			if st.FilesDeleted {
				deleted[st.ID] = true
			} else {
				delete(candidates, st.ID) // live upload: keep
			}
		}
	}
	var errs []error
	for id, e := range candidates {
		var ok bool
		var err error
		if deleted[id] {
			ok, err = s.remove(e.Name()) // code deleted: no grace period
		} else {
			ok, err = s.removeIfOlder(e.Name(), e, now.Add(-orphanGrace))
		}
		if ok {
			removed++
		}
		errs = append(errs, err)
	}

	tmps, err := fs.ReadDir(s.root.FS(), tmpDir)
	if err != nil {
		return removed, errors.Join(append(errs, err)...)
	}
	for _, e := range tmps {
		if !strings.HasSuffix(e.Name(), ".part") || !e.Type().IsRegular() {
			logger.WarnContext(ctx, "unexpected entry in the upload temporary directory", "name", e.Name())
			continue
		}
		ok, err := s.removeIfOlder(tmpDir+"/"+e.Name(), e, now.Add(-tmpGrace))
		if ok {
			removed++
		}
		errs = append(errs, err)
	}
	return removed, errors.Join(errs...)
}

func (s *Service) removeIfOlder(name string, e fs.DirEntry, cutoff time.Time) (bool, error) {
	info, err := e.Info()
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.ModTime().Before(cutoff) {
		return false, nil
	}
	return s.remove(name)
}

func (s *Service) remove(name string) (bool, error) {
	err := s.root.Remove(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
