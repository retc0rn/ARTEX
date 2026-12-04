-- WS3 (SSH execution profiles): named execution targets agents can be routed to
-- (docs/fork/DESIGN.md §4).
--
-- exec_profiles: one row per remote execution target (external Kali VM, GPU
-- hashcat box, per-client internal VM, ...). kind='ssh' executes over SSH from
-- the panel; kind='local' is the reserved pseudo-profile for the configured
-- artex-runner (today's behavior). ssh_key/ssh_password are secret columns
-- (AES-256-GCM at rest, AAD exec_profiles.<col>, see db/secrets.go); host_key is
-- the pinned SSH host public key (TOFU on first connect, strict afterwards).
--
-- exec_route_rules: global argv-prefix routing (e.g. hashcat -> gpu-hashcat);
-- longest-prefix match on the basename of argv[0]. Per-task binding lives on
-- tasks.exec_profile_id; per-intent planner overrides live in the intent payload.
--
-- The tasks CHECK/FK are named so a later migration can ALTER or DROP them by
-- name (repo convention, see 0029_users.sql).

CREATE TABLE IF NOT EXISTS exec_profiles (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL UNIQUE,
    kind           TEXT NOT NULL DEFAULT 'ssh',
    host           TEXT NOT NULL DEFAULT '',
    port           INT  NOT NULL DEFAULT 22,
    username       TEXT NOT NULL DEFAULT '',
    auth_kind      TEXT NOT NULL DEFAULT 'key',
    ssh_key        TEXT NOT NULL DEFAULT '',
    ssh_password   TEXT NOT NULL DEFAULT '',
    host_key       TEXT NOT NULL DEFAULT '',
    remote_root    TEXT NOT NULL DEFAULT '',
    upstream_proxy TEXT NOT NULL DEFAULT '',
    concurrency    INT  NOT NULL DEFAULT 4,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE exec_profiles DROP CONSTRAINT IF EXISTS exec_profiles_kind_check;
ALTER TABLE exec_profiles ADD CONSTRAINT exec_profiles_kind_check
    CHECK (kind IN ('ssh', 'local'));

ALTER TABLE exec_profiles DROP CONSTRAINT IF EXISTS exec_profiles_auth_kind_check;
ALTER TABLE exec_profiles ADD CONSTRAINT exec_profiles_auth_kind_check
    CHECK (auth_kind IN ('key', 'password'));

ALTER TABLE exec_profiles DROP CONSTRAINT IF EXISTS exec_profiles_port_check;
ALTER TABLE exec_profiles ADD CONSTRAINT exec_profiles_port_check
    CHECK (port BETWEEN 1 AND 65535);

ALTER TABLE exec_profiles DROP CONSTRAINT IF EXISTS exec_profiles_concurrency_check;
ALTER TABLE exec_profiles ADD CONSTRAINT exec_profiles_concurrency_check
    CHECK (concurrency BETWEEN 1 AND 64);

CREATE TABLE IF NOT EXISTS exec_route_rules (
    id          BIGSERIAL PRIMARY KEY,
    argv_prefix TEXT NOT NULL UNIQUE,
    profile_id  BIGINT NOT NULL REFERENCES exec_profiles(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS exec_profile_id BIGINT;

ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_exec_profile_id_fkey;
ALTER TABLE tasks ADD CONSTRAINT tasks_exec_profile_id_fkey
    FOREIGN KEY (exec_profile_id) REFERENCES exec_profiles(id) ON DELETE SET NULL;
