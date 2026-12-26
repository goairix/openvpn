-- M10: SD-WAN link quality SLA samples and failover events (PostgreSQL)

CREATE TABLE IF NOT EXISTS link_quality_samples (
    id BIGSERIAL PRIMARY KEY,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    target_addr TEXT NOT NULL DEFAULT '',
    sampled_at TEXT NOT NULL,
    rtt_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    jitter_ms DOUBLE PRECISION NOT NULL DEFAULT 0,
    loss_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
    reachable BOOLEAN NOT NULL DEFAULT TRUE,
    status TEXT NOT NULL DEFAULT 'healthy'
);

CREATE INDEX IF NOT EXISTS idx_link_quality_sampled ON link_quality_samples (sampled_at DESC);
CREATE INDEX IF NOT EXISTS idx_link_quality_gw_target ON link_quality_samples (gateway_id, target_kind, target_id);

CREATE TABLE IF NOT EXISTS link_failover_events (
    id BIGSERIAL PRIMARY KEY,
    created_at TEXT NOT NULL,
    scope TEXT NOT NULL,
    from_id TEXT NOT NULL,
    to_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT 'system'
);

CREATE INDEX IF NOT EXISTS idx_link_failover_created ON link_failover_events (created_at DESC);
