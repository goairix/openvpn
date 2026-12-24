CREATE TABLE IF NOT EXISTS geo_ip_ranges (
    cidr TEXT PRIMARY KEY,
    country_code TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_geo_ip_ranges_country ON geo_ip_ranges(country_code);

CREATE TABLE IF NOT EXISTS access_requests (
    id TEXT PRIMARY KEY,
    requester_id TEXT NOT NULL,
    requester_username TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    target_name TEXT NOT NULL,
    duration_minutes INTEGER NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    reviewer_id TEXT NOT NULL DEFAULT '',
    reviewer_username TEXT NOT NULL DEFAULT '',
    review_comment TEXT NOT NULL DEFAULT '',
    granted_expires_at TEXT NOT NULL DEFAULT '',
    request_expires_at TEXT NOT NULL,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    reviewed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_access_requests_status_created ON access_requests(status, created_at);
CREATE INDEX IF NOT EXISTS idx_access_requests_requester ON access_requests(requester_id, created_at);
CREATE INDEX IF NOT EXISTS idx_access_requests_target ON access_requests(target_kind, target_id);

CREATE TABLE IF NOT EXISTS stepup_grants (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    verified_method TEXT NOT NULL,
    client_ip TEXT NOT NULL DEFAULT '',
    verified_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL DEFAULT '',
    revoked_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_stepup_user_active ON stepup_grants(user_id, revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS review_campaigns (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    scope_kind TEXT NOT NULL,
    scope_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    due_at TEXT NOT NULL,
    auto_revoke_on_overdue INTEGER NOT NULL DEFAULT 0,
    gateway_id TEXT NOT NULL DEFAULT 'default',
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_review_campaigns_status_due ON review_campaigns(status, due_at);

CREATE TABLE IF NOT EXISTS review_items (
    id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    subject_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_name TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    target_name TEXT NOT NULL,
    original_expires_at TEXT NOT NULL DEFAULT '',
    reviewer_id TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL DEFAULT 'pending',
    new_expires_at TEXT NOT NULL DEFAULT '',
    comment TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decided_at TEXT NOT NULL DEFAULT '',
    applied_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_review_items_campaign ON review_items(campaign_id, decision);
CREATE INDEX IF NOT EXISTS idx_review_items_reviewer ON review_items(reviewer_id, decision);
