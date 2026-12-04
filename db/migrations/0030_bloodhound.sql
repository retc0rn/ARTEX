-- BloodHound ingest (fork WS1 slice 3): collected AD object and relation data,
-- stored per exploration at full depth, indexed for agent queries.
--
-- BloodHound exports are operator-collected, not target-response-shaped, but
-- object names are still untrusted text: every text column rejects control
-- characters, and the free-text properties live only in props JSONB (read back
-- through the query tool, which is untrusted-framed tool output).
--
-- Every CHECK constraint is named, so a later migration can ALTER or DROP it
-- by name.

-- One row per AD object (user, group, computer, domain, ou, gpo, container).
CREATE TABLE IF NOT EXISTS bh_nodes (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL,
    -- The object SID or GUID, validated as a token by the writer.
    object_id      TEXT NOT NULL
                   CONSTRAINT bh_nodes_object_id_limits
                   CHECK (length(object_id) <= 128 AND object_id !~ '[[:cntrl:]]'),
    kind           TEXT NOT NULL
                   CONSTRAINT bh_nodes_kind_valid
                   CHECK (kind IN ('user','group','computer','domain','ou','gpo','container')),
    -- Display name (SAM/UPN-style). May be blank when the export's name fails
    -- validation; the object_id still identifies the node.
    name           TEXT NOT NULL DEFAULT ''
                   CONSTRAINT bh_nodes_name_limits
                   CHECK (length(name) <= 256 AND name !~ '[[:cntrl:]]'),
    domain         TEXT NOT NULL DEFAULT ''
                   CONSTRAINT bh_nodes_domain_limits
                   CHECK (length(domain) <= 256 AND domain !~ '[[:cntrl:]]'),
    highvalue      BOOLEAN NOT NULL DEFAULT FALSE,
    enabled        BOOLEAN,
    -- Typed scalar properties (booleans, numbers, timestamps) selected by the
    -- parser; free text stays out of indexed columns.
    props          JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_bh_nodes_exploration_object UNIQUE (exploration_id, object_id, kind)
);

-- One row per relation. kind is the BloodHound edge name (MemberOf, AdminTo,
-- HasSession, GenericAll, ...), validated as a letter token by the writer.
-- Direction follows BloodHound convention: src holds the right/membership ON
-- dst (member -[MemberOf]-> group; computer -[HasSession]-> user).
CREATE TABLE IF NOT EXISTS bh_edges (
    id             BIGSERIAL PRIMARY KEY,
    exploration_id BIGINT NOT NULL,
    src            TEXT NOT NULL
                   CONSTRAINT bh_edges_src_limits
                   CHECK (length(src) <= 128 AND src !~ '[[:cntrl:]]'),
    dst            TEXT NOT NULL
                   CONSTRAINT bh_edges_dst_limits
                   CHECK (length(dst) <= 128 AND dst !~ '[[:cntrl:]]'),
    kind           TEXT NOT NULL
                   CONSTRAINT bh_edges_kind_limits
                   CHECK (length(kind) <= 64 AND kind ~ '^[A-Za-z]+$'),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT uq_bh_edges_exploration_edge UNIQUE (exploration_id, src, dst, kind)
);

CREATE INDEX IF NOT EXISTS idx_bh_nodes_kind ON bh_nodes (exploration_id, kind);
CREATE INDEX IF NOT EXISTS idx_bh_nodes_highvalue ON bh_nodes (exploration_id) WHERE highvalue;
CREATE INDEX IF NOT EXISTS idx_bh_nodes_name ON bh_nodes (exploration_id, lower(name));
CREATE INDEX IF NOT EXISTS idx_bh_edges_src ON bh_edges (exploration_id, src, kind);
CREATE INDEX IF NOT EXISTS idx_bh_edges_dst ON bh_edges (exploration_id, dst, kind);
CREATE INDEX IF NOT EXISTS idx_bh_edges_kind ON bh_edges (exploration_id, kind);
