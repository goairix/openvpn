CREATE TABLE IF NOT EXISTS dns_query_logs (
    id INTEGER PRIMARY KEY,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    bucket_start TEXT NOT NULL,
    src_tunnel_ip TEXT NOT NULL,
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    action TEXT NOT NULL,
    answer TEXT NOT NULL DEFAULT '',
    device_id TEXT NOT NULL DEFAULT '',
    user_id TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '',
    device_name TEXT NOT NULL DEFAULT '',
    hits INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dns_logs_bucket ON dns_query_logs(bucket_start);
CREATE INDEX IF NOT EXISTS idx_dns_logs_user_bucket ON dns_query_logs(user_id, bucket_start);
CREATE INDEX IF NOT EXISTS idx_dns_logs_qname_bucket ON dns_query_logs(qname, bucket_start);
CREATE INDEX IF NOT EXISTS idx_dns_logs_action_bucket ON dns_query_logs(action, bucket_start);
