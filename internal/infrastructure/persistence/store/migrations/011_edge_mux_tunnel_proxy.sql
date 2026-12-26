-- M9: Edge connectors, reverse tunnel services, and edge access logs (SQLite)

CREATE TABLE IF NOT EXISTS edge_connectors (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT NOT NULL DEFAULT '',
    last_remote_ip TEXT NOT NULL DEFAULT '',
    last_version TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_edge_connectors_gateway ON edge_connectors (gateway_id);

CREATE TABLE IF NOT EXISTS tunnel_services (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    connector_id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    local_target TEXT NOT NULL,
    access_mode TEXT NOT NULL DEFAULT 'zero_trust',
    resource_id TEXT NOT NULL DEFAULT '',
    public_host TEXT NOT NULL DEFAULT '',
    listen_port INTEGER NOT NULL DEFAULT 0,
    allowed_source_cidrs_json TEXT NOT NULL DEFAULT '[]',
    rate_limit_rps INTEGER NOT NULL DEFAULT 0,
    rate_limit_burst INTEGER NOT NULL DEFAULT 0,
    max_connections INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL DEFAULT '',
    exit_profile_id TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tunnel_services_connector ON tunnel_services (connector_id);
CREATE INDEX IF NOT EXISTS idx_tunnel_services_public_host ON tunnel_services (public_host);

CREATE TABLE IF NOT EXISTS edge_access_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL,
    target TEXT NOT NULL,
    action TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_edge_access_logs_created ON edge_access_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_edge_access_logs_kind_action ON edge_access_logs (kind, action);
