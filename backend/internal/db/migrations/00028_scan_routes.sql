-- F-004 (0.5): the routes that the code of a scan declares.

-- +goose Up
-- In the order in which Express looks at them. They come from the scanned
-- code: plain text (SEC-16). They are deleted with it (SEC-43).
CREATE TABLE scan_routes (
    scan_id    uuid  NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    position   int   NOT NULL CHECK (position BETWEEN 0 AND 4999),
    method     text  NOT NULL CHECK (method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'ALL', 'USE')),
    -- With its parameters, as in /users/:id. If it is not a fixed text, it is
    -- the code that makes it.
    path       text  NOT NULL CHECK (octet_length(path) <= 1024),
    -- The scan found a secret where the path is written, so it is not kept
    -- (SEC-42).
    hidden     bool  NOT NULL DEFAULT false CHECK (NOT hidden OR path = ''),
    file_path  text  NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    line       int   NOT NULL CHECK (line >= 1),
    -- Why it is not resolved: its path is not a fixed text, what handles it is
    -- not in the code, or nothing says where its router is used.
    reason     text  CHECK (reason IN ('path', 'code', 'router')),
    -- Lists of {file, from, to}: the functions that run, of which the last one
    -- handles the route if it is resolved, and where its path is written.
    code       jsonb NOT NULL CHECK (jsonb_typeof(code) = 'array' AND (reason IS NOT NULL OR jsonb_array_length(code) > 0)),
    texts      jsonb NOT NULL CHECK (jsonb_typeof(texts) = 'array'),
    -- A list of {name, place}: the parameters of the path and those that the
    -- code reads.
    params     jsonb NOT NULL CHECK (jsonb_typeof(params) = 'array'),
    PRIMARY KEY (scan_id, position)
);

-- Null if the routes were not looked for. The totals count those that were not
-- kept, and stay when the routes are deleted.
ALTER TABLE scan_jobs
    ADD COLUMN routes_total int,
    ADD COLUMN routes_resolved int,
    ADD COLUMN routes_partial bool NOT NULL DEFAULT false,
    ADD CONSTRAINT scan_jobs_routes_check CHECK (
        (routes_total IS NULL) = (routes_resolved IS NULL)
        AND (routes_total IS NULL OR routes_resolved BETWEEN 0 AND routes_total)
        AND (routes_total IS NOT NULL OR NOT routes_partial));

-- +goose Down
ALTER TABLE scan_jobs
    DROP CONSTRAINT scan_jobs_routes_check,
    DROP COLUMN routes_partial,
    DROP COLUMN routes_resolved,
    DROP COLUMN routes_total;
DROP TABLE scan_routes;
