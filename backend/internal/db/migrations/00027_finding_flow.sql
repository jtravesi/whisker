-- F-004 (0.5): how a value gets from the request to a flaw in the code.

-- +goose Up
-- Apart from the findings, because lists do not need it. The code comes from
-- the scanned project: plain text (SEC-16).
CREATE TABLE finding_flow (
    finding_id uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    -- The source is the first one and the sink the last one.
    position   int  NOT NULL CHECK (position BETWEEN 0 AND 21),
    kind       text NOT NULL CHECK (kind IN ('source', 'step', 'sink')),
    file_path  text NOT NULL CHECK (octet_length(file_path) BETWEEN 1 AND 1024),
    line       int  NOT NULL CHECK (line >= 1),
    code       text NOT NULL CHECK (char_length(code) <= 1024),
    -- The scan found a secret in this line, so its code is not kept (SEC-42).
    hidden     bool NOT NULL DEFAULT false CHECK (NOT hidden OR code = ''),
    PRIMARY KEY (finding_id, position)
);

-- The parameters of the request that carry the value, when the code says
-- which ones. One of them is enough to reach the flaw.
CREATE TABLE finding_params (
    finding_id uuid NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    position   int  NOT NULL CHECK (position BETWEEN 0 AND 9),
    name       text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 256),
    place      text NOT NULL CHECK (place IN ('query', 'body', 'path', 'header', 'cookie')),
    PRIMARY KEY (finding_id, position)
);

-- +goose Down
DROP TABLE finding_params;
DROP TABLE finding_flow;
