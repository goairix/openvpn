CREATE TABLE IF NOT EXISTS fqdn_resolutions (
    gateway_id TEXT NOT NULL DEFAULT 'default',
    domain TEXT NOT NULL,
    ip TEXT NOT NULL,
    resolved_at TEXT NOT NULL,
    grace_until TEXT NOT NULL,
    PRIMARY KEY (gateway_id, domain, ip)
);
CREATE INDEX IF NOT EXISTS idx_fqdn_resolutions_grace ON fqdn_resolutions(grace_until);

CREATE TABLE IF NOT EXISTS flow_logs (
    id INTEGER PRIMARY KEY,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    bucket_start TEXT NOT NULL,
    action TEXT NOT NULL,
    protocol TEXT NOT NULL,
    src_tunnel_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    device_id TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    device_name TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_flow_logs_bucket ON flow_logs(bucket_start);
CREATE INDEX IF NOT EXISTS idx_flow_logs_user_bucket ON flow_logs(user_id, bucket_start);
CREATE INDEX IF NOT EXISTS idx_flow_logs_action_bucket ON flow_logs(action, bucket_start);
CREATE INDEX IF NOT EXISTS idx_flow_logs_dst_bucket ON flow_logs(dst_ip, bucket_start);

CREATE TABLE IF NOT EXISTS anomaly_events (
    id TEXT PRIMARY KEY,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    rule_kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    device_id TEXT NOT NULL DEFAULT '',
    device_name TEXT NOT NULL DEFAULT '',
    tunnel_ip TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    auto_isolated INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,
    resolved_by TEXT NOT NULL DEFAULT '',
    resolved_at TEXT NOT NULL DEFAULT '',
    resolve_comment TEXT NOT NULL DEFAULT '',
    detected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_anomaly_status_detected ON anomaly_events(status, detected_at);
CREATE INDEX IF NOT EXISTS idx_anomaly_user_detected ON anomaly_events(user_id, detected_at);
