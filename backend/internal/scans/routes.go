package scans

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
)

// Routes are those that the code of an application declares (F-004).
type Routes struct {
	List []Route
	// Total and Resolved count those that were not kept too.
	Total, Resolved int
	// Partial: part of the code was not read.
	Partial bool
}

// Route is one way into the application. All of it comes from the scanned
// code (SEC-16).
type Route struct {
	// Method is an HTTP one, or one of these: ALL answers all of them, and USE
	// all of them in its path and what is below it.
	Method string
	// Path has its parameters, as in /users/:id. If it is not a fixed text, it
	// is the code that makes it.
	Path string
	File string
	Line int
	// Reason is why it is not resolved: one of RouteReasons, or empty.
	Reason string
	// Code is what runs, in order. If it is resolved, the last one handles it.
	Code []CodeLines
	// Params are the parameters that its path has, or its code reads.
	Params []FlowParam
	// Texts are where its path is written. If the scan finds a secret there,
	// the path is not kept (SEC-42).
	Texts []CodeLines
}

// CodeLines are some lines of a file.
type CodeLines struct {
	File string `json:"file"`
	From int    `json:"from"`
	To   int    `json:"to"`
}

// Reasons why a route is not resolved.
const (
	// RoutePath: its path is not a fixed text.
	RoutePath = "path"
	// RouteCode: what handles it is not in the code.
	RouteCode = "code"
	// RouteRouter: nothing in the code says where its router is used.
	RouteRouter = "router"
)

// RouteMethods are those that a route can have.
var RouteMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL", "USE"}

// Limits of the routes, as the scan_routes table checks them.
const (
	MaxRoutes      = 5000
	MaxRoutePath   = 1024
	MaxRoutePlaces = 20
	MaxRouteParams = 50
)

func checkRoutes(r Routes) error {
	if len(r.List) > MaxRoutes || r.Total < len(r.List) || r.Total > math.MaxInt32 || r.Resolved < 0 || r.Resolved > r.Total {
		return errors.New("bad number of routes")
	}
	for i, one := range r.List {
		if err := CheckRoute(one); err != nil {
			return fmt.Errorf("route %d: %w", i, err)
		}
	}
	return nil
}

// CheckRoute reports what in a route the database would refuse.
func CheckRoute(r Route) error {
	lines := func(ls []CodeLines) bool {
		return len(ls) <= MaxRoutePlaces && !slices.ContainsFunc(ls, func(l CodeLines) bool {
			return !CleanPath(l.File) || l.From < 1 || l.To < l.From || l.To > math.MaxInt32
		})
	}
	switch {
	case !slices.Contains(RouteMethods, r.Method):
		return errors.New("bad method")
	case !utf8.ValidString(r.Path) || strings.ContainsRune(r.Path, 0) || len(r.Path) > MaxRoutePath:
		return errors.New("bad path")
	case !CleanPath(r.File) || r.Line < 1 || r.Line > math.MaxInt32:
		return errors.New("bad place")
	case !slices.Contains([]string{"", RoutePath, RouteCode, RouteRouter}, r.Reason):
		return errors.New("bad reason")
	case r.Reason == "" && len(r.Code) == 0:
		return errors.New("resolved without its code")
	case !lines(r.Code) || !lines(r.Texts):
		return errors.New("bad lines")
	case len(r.Params) > MaxRouteParams:
		return errors.New("too many parameters")
	}
	for _, p := range r.Params {
		if err := checkParam(p); err != nil {
			return err
		}
	}
	return nil
}

// routeParam is a parameter of a route as it is stored.
type routeParam struct {
	Name  string `json:"name"`
	Place string `json:"place"`
}

func storeRoutes(ctx context.Context, q *sqlc.Queries, scanID uuid.UUID, rs []Route) error {
	if len(rs) == 0 {
		return nil
	}
	rows := make([]sqlc.InsertScanRoutesParams, len(rs))
	for i, r := range rs {
		params := make([]routeParam, len(r.Params))
		for j, p := range r.Params {
			params[j] = routeParam(p)
		}
		row := sqlc.InsertScanRoutesParams{
			ScanID: scanID, Position: int32(i), Method: r.Method, Path: r.Path, FilePath: r.File, Line: int32(r.Line), //nolint:gosec // checked by CheckOutcome
		}
		if r.Reason != "" {
			row.Reason = &r.Reason
		}
		var errs [3]error
		row.Code, errs[0] = json.Marshal(append([]CodeLines{}, r.Code...))
		row.Texts, errs[1] = json.Marshal(append([]CodeLines{}, r.Texts...))
		row.Params, errs[2] = json.Marshal(params)
		if err := errors.Join(errs[:]...); err != nil {
			return err
		}
		rows[i] = row
	}
	_, err := q.InsertScanRoutes(ctx, rows)
	return err
}

// ListedRoute is a stored route.
type ListedRoute struct {
	Route
	// Hidden: a secret of the scan is where its path is written, so there is
	// no path.
	Hidden bool
}

// Whether the routes of a scan can be seen.
const (
	RoutesAvailable = "available"
	// RoutesPending: a secret in one of them may not be known yet.
	RoutesPending = "pending"
	RoutesDeleted = "deleted"
)

// RoutesPage is a page of the routes of a scan.
type RoutesPage struct {
	Routes []ListedRoute
	// Total counts those that match the filter.
	Total int64
	State string
}

// CodeRoutes returns the routes that the code of a scan declares: those that
// are resolved, those that are not, or all of them.
func (s *Service) CodeRoutes(ctx context.Context, p auth.Principal, projectID, id uuid.UUID, resolved *bool, limit, offset int32) (RoutesPage, error) {
	out := RoutesPage{Routes: []ListedRoute{}, State: RoutesAvailable}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		if err := viewer(ctx, q, p, projectID); err != nil {
			return err
		}
		sum, err := q.ScanRoutesSummary(ctx, sqlc.ScanRoutesSummaryParams{ProjectID: projectID, ScanID: id, Resolved: resolved})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		switch {
		case sum.Deleted:
			out.State = RoutesDeleted
			return nil
		case sum.Waiting:
			out.State = RoutesPending
			return nil
		}
		out.Total = sum.Kept
		rows, err := q.ListScanRoutes(ctx, sqlc.ListScanRoutesParams{ScanID: id, Resolved: resolved, Lim: limit, Off: offset})
		if err != nil {
			return err
		}
		for _, r := range rows {
			one := ListedRoute{Route: Route{Method: r.Method, Path: r.Path, File: r.FilePath, Line: int(r.Line)}, Hidden: r.Hidden}
			if r.Reason != nil {
				one.Reason = *r.Reason
			}
			var params []routeParam
			if err := errors.Join(json.Unmarshal(r.Code, &one.Code), json.Unmarshal(r.Texts, &one.Texts), json.Unmarshal(r.Params, &params)); err != nil {
				return fmt.Errorf("route of a scan: %w", err)
			}
			for _, p := range params {
				one.Params = append(one.Params, FlowParam(p))
			}
			out.Routes = append(out.Routes, one)
		}
		return nil
	})
	if err != nil {
		return RoutesPage{}, err
	}
	return out, nil
}
