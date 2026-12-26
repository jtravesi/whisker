-- F-009 (0.5): scans of source code and application together, and the modes of
-- the scans that found each vulnerability.

-- +goose Up
ALTER TABLE scans
    DROP CONSTRAINT scans_mode_check,
    ADD CONSTRAINT scans_mode_check CHECK (mode IN ('sast', 'black_box', 'gray_box', 'white_box')),
    DROP CONSTRAINT scans_input,
    ADD CONSTRAINT scans_input CHECK (CASE mode
        WHEN 'sast' THEN upload_id IS NOT NULL AND num_nonnulls(target_id, target, intensity) = 0
        WHEN 'white_box' THEN num_nulls(upload_id, target_id, target, intensity) = 0
        ELSE upload_id IS NULL AND num_nulls(target_id, target, intensity) = 0
    END),
    -- In a white box scan it is optional.
    DROP CONSTRAINT scans_test_user,
    ADD CONSTRAINT scans_test_user CHECK (CASE mode
        WHEN 'gray_box' THEN num_nulls(test_user_id, test_user_name, test_user_method) = 0
        WHEN 'white_box' THEN num_nonnulls(test_user_id, test_user_name, test_user_method) IN (0, 3)
        ELSE num_nonnulls(test_user_id, test_user_name, test_user_method) = 0
    END);

-- The category and who found it no longer say the mode. A worker of the earlier
-- version that is still running while this upgrade does cannot store new
-- vulnerabilities: its job fails to record, and the new one runs it again.
ALTER TABLE vulnerabilities ADD COLUMN modes text[];
UPDATE vulnerabilities v SET modes = m.modes
FROM (
    SELECT f.project_id, f.fingerprint, array_agg(DISTINCT s.mode ORDER BY s.mode) AS modes
    FROM findings f JOIN scans s ON s.id = f.scan_id
    GROUP BY f.project_id, f.fingerprint
) m
WHERE m.project_id = v.project_id AND m.fingerprint = v.fingerprint;
-- Its findings refer to it, so there are always some.
SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE vulnerabilities
    ALTER COLUMN modes SET NOT NULL,
    ADD CONSTRAINT vulnerabilities_modes_check CHECK (
        cardinality(modes) > 0 AND modes <@ ARRAY['sast', 'black_box', 'gray_box', 'white_box']);

-- +goose Down
-- White box scans do not fit the earlier version: they are lost, with what only
-- they found. The rest goes back to what the others last found.
DELETE FROM vulnerabilities v WHERE v.modes = ARRAY['white_box'];
DELETE FROM vulnerability_access a
WHERE NOT EXISTS (
    SELECT 1 FROM vulnerabilities v
    JOIN findings f ON f.project_id = v.project_id AND f.fingerprint = v.fingerprint
    JOIN scans s ON s.id = f.scan_id
    WHERE v.id = a.vulnerability_id AND s.mode <> 'white_box' AND s.test_user_id IS NOT DISTINCT FROM a.test_user_id);
UPDATE vulnerability_access a SET first_scan_id = o.first_scan_id, last_scan_id = o.last_scan_id, finding_id = o.finding_id
FROM (
    SELECT v.id, s.test_user_id,
        (array_agg(s.id ORDER BY s.number))[1] AS first_scan_id,
        (array_agg(s.id ORDER BY s.number DESC))[1] AS last_scan_id,
        (array_agg(f.id ORDER BY s.number DESC, f.cvss40_score DESC, f.rule_id, f.id))[1] AS finding_id
    FROM vulnerabilities v
    JOIN findings f ON f.project_id = v.project_id AND f.fingerprint = v.fingerprint
    JOIN scans s ON s.id = f.scan_id
    WHERE v.category = 'dast' AND s.mode <> 'white_box'
    GROUP BY v.id, s.test_user_id
) o
WHERE o.id = a.vulnerability_id AND o.test_user_id IS NOT DISTINCT FROM a.test_user_id;
UPDATE vulnerabilities v SET first_scan_id = o.first_scan_id, last_scan_id = o.last_scan_id,
    cvss31_score = a.cvss31_score, cvss31_finding_id = a.id, cvss40_score = b.cvss40_score, cvss40_finding_id = b.id
FROM (
    SELECT x.project_id, x.fingerprint,
        (array_agg(s.id ORDER BY s.number))[1] AS first_scan_id,
        (array_agg(s.id ORDER BY s.number DESC))[1] AS last_scan_id,
        (array_agg(x.id ORDER BY s.number DESC, x.cvss31_score DESC, x.rule_id, x.id))[1] AS lead31,
        (array_agg(x.id ORDER BY s.number DESC, x.cvss40_score DESC, x.rule_id, x.id))[1] AS lead40
    FROM findings x JOIN scans s ON s.id = x.scan_id
    WHERE s.mode <> 'white_box'
    GROUP BY x.project_id, x.fingerprint
) o, findings a, findings b
WHERE o.project_id = v.project_id AND o.fingerprint = v.fingerprint AND 'white_box' = ANY(v.modes)
  AND a.id = o.lead31 AND b.id = o.lead40;
DELETE FROM scans WHERE mode = 'white_box';
SET CONSTRAINTS ALL IMMEDIATE;
ALTER TABLE vulnerabilities DROP COLUMN modes;
ALTER TABLE scans
    DROP CONSTRAINT scans_test_user,
    ADD CONSTRAINT scans_test_user CHECK (
        num_nonnulls(test_user_id, test_user_name, test_user_method) = CASE mode WHEN 'gray_box' THEN 3 ELSE 0 END),
    DROP CONSTRAINT scans_input,
    ADD CONSTRAINT scans_input CHECK (CASE mode
        WHEN 'sast' THEN upload_id IS NOT NULL AND num_nonnulls(target_id, target, intensity) = 0
        ELSE upload_id IS NULL AND num_nulls(target_id, target, intensity) = 0
    END),
    DROP CONSTRAINT scans_mode_check,
    ADD CONSTRAINT scans_mode_check CHECK (mode IN ('sast', 'black_box', 'gray_box'));
