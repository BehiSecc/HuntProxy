-- Track unique stored bodies referenced by each project so repeated fetches of
-- identical responses/requests only bill their body bytes once per project,
-- while exchanges without a stored body (NULL body_id) bill zero body bytes.

CREATE TABLE IF NOT EXISTS project_body_refs (
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    body_id INTEGER NOT NULL REFERENCES bodies(id) ON DELETE CASCADE,
    byte_len INTEGER NOT NULL CHECK (byte_len >= 0),
    ref_count INTEGER NOT NULL CHECK (ref_count > 0),
    PRIMARY KEY (project_id, body_id)
);

-- Deleting a body checks referencing rows; index body_id so foreign-key checks
-- and cascades never scan project_body_refs.
CREATE INDEX IF NOT EXISTS idx_project_body_refs_body
    ON project_body_refs(body_id);

DELETE FROM project_body_refs;

INSERT INTO project_body_refs (project_id, body_id, byte_len, ref_count)
SELECT
    grouped.project_id,
    grouped.body_id,
    CASE WHEN b.original_length > 0 THEN b.original_length ELSE 0 END,
    grouped.ref_count
FROM (
    SELECT project_id, body_id, COUNT(*) AS ref_count
    FROM (
        SELECT project_id, exchange_id, request_body_id AS body_id
        FROM exchanges
        WHERE request_body_id IS NOT NULL
        UNION
        SELECT project_id, exchange_id, response_body_id AS body_id
        FROM exchanges
        WHERE response_body_id IS NOT NULL
    )
    GROUP BY project_id, body_id
) grouped
JOIN projects p ON p.id = grouped.project_id
JOIN bodies b ON b.id = grouped.body_id;

INSERT INTO project_usage (
    project_id, exchange_count, request_body_bytes, response_body_bytes,
    header_bytes, accounted_bytes, updated_at
)
SELECT
    p.id,
    COALESCE(e.exchange_count, 0),
    COALESCE(e.request_body_bytes, 0),
    COALESCE(e.response_body_bytes, 0),
    COALESCE(h.header_bytes, 0),
    COALESCE(e.overhead_bytes, 0) + COALESCE(h.accounted_bytes, 0) + COALESCE(r.unique_body_bytes, 0),
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
FROM projects p
LEFT JOIN (
    SELECT project_id,
           COUNT(*) AS exchange_count,
           COALESCE(SUM(CASE WHEN request_length > 0 THEN request_length ELSE 0 END), 0) AS request_body_bytes,
           COALESCE(SUM(CASE WHEN response_length > 0 THEN response_length ELSE 0 END), 0) AS response_body_bytes,
           COALESCE(SUM(
               512
               + length(CAST(protocol AS BLOB))
               + length(CAST(method AS BLOB))
               + length(CAST(scheme AS BLOB))
               + length(CAST(authority AS BLOB))
               + length(CAST(host AS BLOB))
               + length(CAST(path AS BLOB))
               + COALESCE(length(CAST(query AS BLOB)), 0)
               + COALESCE(length(CAST(mime AS BLOB)), 0)
               + COALESCE(length(CAST(transport_profile AS BLOB)), 0)
               + COALESCE(length(CAST(page_title AS BLOB)), 0)
               + COALESCE(length(CAST(error_message AS BLOB)), 0)
           ), 0) AS overhead_bytes
    FROM exchanges
    GROUP BY project_id
) e ON e.project_id = p.id
LEFT JOIN (
    SELECT project_id,
           COALESCE(SUM(length(CAST(name AS BLOB)) + length(CAST(value AS BLOB))), 0) AS header_bytes,
           COALESCE(SUM(64 + length(CAST(name AS BLOB)) + length(CAST(value AS BLOB))), 0) AS accounted_bytes
    FROM message_headers
    GROUP BY project_id
) h ON h.project_id = p.id
LEFT JOIN (
    SELECT project_id,
           COALESCE(SUM(byte_len), 0) AS unique_body_bytes
    FROM project_body_refs
    GROUP BY project_id
) r ON r.project_id = p.id
WHERE 1 = 1
ON CONFLICT(project_id) DO UPDATE SET
    exchange_count = excluded.exchange_count,
    request_body_bytes = excluded.request_body_bytes,
    response_body_bytes = excluded.response_body_bytes,
    header_bytes = excluded.header_bytes,
    accounted_bytes = excluded.accounted_bytes,
    updated_at = excluded.updated_at;
