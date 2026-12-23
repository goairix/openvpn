# Platform Hardening, Persistent Sessions & Capability Upgrade Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver all prioritized security, persistence, observability, L4 authorization, and frontend performance upgrades across the OpenVPN management platform without breaking existing SQLite, PostgreSQL, or Docker deployments.

**Architecture:** Implement in three incremental phases with strict backward compatibility at every boundary: (1) auth rate limiting, persistent SQL sessions, paginated audit + policy pruning, and certificate lifecycle automation; (2) TLS hot reload, optional AES-256-GCM LDAP credential encryption, and gateway diagnostics; (3) optional L4 port/protocol resource rules down to nftables and frontend route-level code splitting. Each task ends with passing unit/race tests and a focused commit.

**Tech Stack:** Go 1.26 (stdlib + existing `pgx/v5` & `modernc.org/sqlite`), nftables, React 19 + TypeScript + Vite 6 + Ant Design 6, Docker Compose v2.

**Spec:** [docs/superpowers/specs/2026-12-23-platform-hardening-design.md](../specs/2026-12-23-platform-hardening-design.md)

## Global Constraints

- Work directly in the main repository checkout; do not create git worktrees.
- Zero new Go or npm dependencies unless strictly necessary; use Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/sha256`, `crypto/tls`).
- Never store plaintext session tokens in SQL or leak passwords, private keys, DSNs, or encryption keys in logs, audit events, or error responses.
- Keep default SQLite, built-in PostgreSQL, external PostgreSQL, and existing L3 resources 100% backward compatible.
- Verify Go changes with `gofmt`, `go test -race`, `go vet ./...`, and `go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`; verify frontend changes with `npm --prefix web run format:check`, `lint`, and `build`; verify Docker with `deploy/docker/tests/smoke.py --db all`.

## Review Focus

- Spoofed `X-Forwarded-For` header from an untrusted client must NEVER bypass login rate limiting when `-trusted-proxies` is unset or does not match `RemoteAddr`.
- Restarting `openvpn-admin` with persisted sessions must preserve valid logins while STILL invalidating sessions immediately if the user's password was reset, account disabled, or realm cookie swapped.
- Pruning `desired_policies` must NEVER delete the version currently active on the gateway (even if the gateway lags behind `latest - 100`), so revocation isolation comparisons always find `active.Version`.
- Configuring an encryption key on an existing deployment with plaintext LDAP credentials must still read/authenticate seamlessly, whereas starting WITHOUT a key against already-encrypted LDAP credentials must fail explicitly rather than silently clearing LDAP config.
- L4 port rules must reject malformed ports/protocols (`0`, `>65535`, `From > To`, non-tcp/udp), preserve default-deny on ungranted ports, and trigger revocation isolation when a user's allowed port range shrinks (e.g. full IP → single TCP port, or `8000-8080` → `8000-8010`).

---

### Task 1: Per-IP/Account Login Rate Limiter & Trusted Proxy Resolution

**Files:**
- Create: `internal/admin/ratelimit.go`
- Create: `internal/admin/ratelimit_test.go`
- Modify: `internal/admin/routes.go`
- Modify: `cmd/openvpn-admin/config.go`
- Modify: `cmd/openvpn-admin/bootstrap.go`
- Modify: `deploy/docker/compose.yaml`, `deploy/docker/entrypoint.sh`, `deploy/docker/.env.example`

**Interfaces:**
- Consumes: `net/netip.Prefix`, `http.Request`
- Produces:
  - `Options.TrustedProxies []netip.Prefix`
  - `clientIP(r *http.Request, trusted []netip.Prefix) string`
  - `type loginLimiter struct` with `Allow(ip, username string, now time.Time) bool`, `RecordFailure(ip, username string, now time.Time)`, `RecordSuccess(ip, username string)`
  - CLI flag `-trusted-proxies` and Docker env `TRUSTED_PROXIES`

- [ ] **Step 1: Write failing tests in `internal/admin/ratelimit_test.go`**
  - `TestClientIPTrustedProxies`: verifies untrusted `RemoteAddr` ignores `X-Forwarded-For`; trusted proxy (`127.0.0.1/32`) extracts rightmost untrusted IP from multi-hop `X-Forwarded-For`.
  - `TestLoginLimiterIsolation`: verifies 5 failures on `(ip1, alice)` locks `(ip1, alice)` without blocking `(ip2, bob)` or `(ip1, bob)`; 30 failures from `ip1` locks `ip1` without blocking `ip2`; successful login resets `(ip, user)` failure count; entry cap evicts stale buckets.
  - `TestLoginDoesNotSerializeAcrossUsers`: verifies a slow LDAP auth for user A does not block local login for user B (no global `loginMu` held across network I/O).

- [ ] **Step 2: Run tests to verify failure**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v -run 'TestClientIP|TestLoginLimiter|TestLoginDoesNotSerialize' ./internal/admin`
  - Expected: FAIL (undefined symbols).

- [ ] **Step 3: Implement `ratelimit.go` and wire into `routes.go`, `cmd/openvpn-admin/`, and Docker env**
  - Remove `loginMu` and `nextLogin` from `app` in `internal/admin/routes.go`; replace with `limiter *loginLimiter`.
  - Parse `-trusted-proxies` in `cmd/openvpn-admin/config.go` (`parseTrustedProxies(raw string) ([]netip.Prefix, error)`) and pass into `admin.Options.TrustedProxies`.
  - Wire optional `TRUSTED_PROXIES` in `deploy/docker/compose.yaml`, `entrypoint.sh`, `.env.example`.

- [ ] **Step 4: Run tests with `-race`**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/admin ./cmd/openvpn-admin`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "fix(admin): replace global login lock with per-IP/account rate limiter"`

---

### Task 2: Persistent SQL Sessions (SQLite & PostgreSQL)

**Files:**
- Modify: `internal/domain/repository.go` (add `SessionRecord` + `SessionStore` optional interface)
- Modify: `internal/store/migrations/001_initial.sql`
- Modify: `internal/store/migrations/postgres/001_initial.sql`
- Create: `internal/store/sessions.go`
- Create: `internal/store/sessions_test.go`
- Modify: `internal/application/service.go` (forward `SessionStore` methods when repo supports them)
- Modify: `internal/admin/routes.go`
- Create: `internal/admin/sessions_persistence_test.go`

**Interfaces:**
- Consumes: `store.Store`, `domain.Repository`
- Produces:
  - `type SessionRecord struct { TokenHash, Realm, UserID, PasswordHash, CSRF string; ExpiresAt, CreatedAt time.Time }`
  - `type SessionStore interface { SaveSession(context.Context, SessionRecord, int) error; GetSession(context.Context, string) (SessionRecord, bool, error); DeleteSession(context.Context, string) error; DeleteUserSessions(context.Context, string) error; PurgeExpiredSessions(context.Context, time.Time) error }`
  - `Options.Sessions domain.SessionStore` (optional; defaults to `options.DB` if it implements `domain.SessionStore`, otherwise in-memory fallback for mock tests)

- [ ] **Step 1: Write failing tests**
  - `internal/store/sessions_test.go`: `TestSessionStoreContract` covering SQLite and PostgreSQL (`OPENVPN_TEST_POSTGRES_DSN`): save, get by token hash, per-user cap (16) evicts oldest session, delete single, delete by user, purge expired, reopen DB retains active sessions.
  - `internal/admin/sessions_persistence_test.go`: `TestPersistentSessionSurvivesAppRestart` (create `app1`, login, construct new `app2` on same SQLite store, verify session cookie works on `app2`, verify DB never contains plaintext cookie token, verify password reset/disable invalidates persisted session and removes it, verify realm isolation).

- [ ] **Step 2: Run tests to verify failure**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v -run 'TestSessionStoreContract|TestPersistentSession' ./internal/store ./internal/admin`
  - Expected: FAIL.

- [ ] **Step 3: Implement `sessions` table DDL, `internal/store/sessions.go`, `application` forwarding, and `admin` integration**
  - Hash cookie tokens with SHA-256 (`hex.EncodeToString`) before storage/lookup so raw session tokens never sit in SQL.
  - Remove the hard 128-session cap; enforce per-user limit of 16 concurrent sessions by evicting oldest sessions for that user.
  - Run periodic expired-session purge inside `reconcile` loop (or lightweight ticker in `cmd/openvpn-admin`).

- [ ] **Step 4: Run tests with `-race` (including real PostgreSQL)**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/store ./internal/application ./internal/admin`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(admin): persist hashed sessions in SQLite and PostgreSQL"`

---

### Task 3: Paginated Audit API & `desired_policies` Retention Pruning

**Files:**
- Modify: `internal/domain/repository.go` (add `AuditPage` & `PolicyPruner` optional interfaces or methods)
- Create: `internal/store/audit_prune.go`
- Create: `internal/store/audit_prune_test.go`
- Modify: `internal/application/service.go`
- Modify: `internal/publish/publish.go`
- Modify: `internal/admin/routes.go`, `internal/admin/audit.go`, `internal/admin/access.go`
- Modify: `web/src/api/types.ts`, `web/src/pages/audit/AuditPage.tsx`, `web/src/pages/audit/AuditLog.tsx`

**Interfaces:**
- Produces:
  - `GET /api/audit?page=1&pageSize=20&q=...` returning `{ Items: []auditEntry, Total: int, Page: int, PageSize: int }` (requires `ModuleAudit`)
  - `Store.PrunePolicies(ctx context.Context, keepRecent int, keepVersion uint64) (int64, error)`
  - `Publisher` calls optional `PrunePolicies(ctx, 100, active.Version)` after confirming `applied` state

- [ ] **Step 1: Write failing tests**
  - `internal/store/audit_prune_test.go`: tests `PrunePolicies` retains the latest 100 versions AND always retains `keepVersion` even when `keepVersion < latest-100`; verifies SQLite and PostgreSQL.
  - `internal/admin/audit_page_test.go`: tests `GET /api/audit` enforces `ModuleAudit`, returns newest-first paginated slices, filters by rendered actor/operation/target/raw action (`q`), and verifies `GET /api/state` no longer dumps unbounded audit history.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v -run 'TestPrunePolicies|TestAuditPagination' ./internal/store ./internal/admin`
  - Expected: FAIL.

- [ ] **Step 3: Implement backend `PrunePolicies`, `GET /api/audit`, and frontend `AuditPage`/`AuditLog` server-side pagination**
  - In `GET /api/audit`, render human-readable entries (reusing `auditEntries`), filter by `q` (case-insensitive substring match across rendered and raw fields), sort newest-first, and slice to `page`/`pageSize` (clamped `1 <= pageSize <= 100`).
  - Keep `GET /api/state` slim (omit `Audit` when not requested or remove from `/api/state` after updating frontend `AuditPage.tsx` and checking `web/tests/audit.cjs`!).
  - Update `web/src/pages/audit/AuditPage.tsx` and `AuditLog.tsx` to fetch `GET /api/audit` with server-side pagination & search.

- [ ] **Step 4: Run Go & frontend tests**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/store ./internal/publish ./internal/admin` and `npm --prefix web run lint && npm --prefix web run build`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(audit): paginate audit endpoint and prune old desired_policies"`

---

### Task 4: OpenVPN Server Certificate Auto-Renewal & Client Certificate Early Renewal / Expiry Warning

**Files:**
- Modify: `internal/credential/pki.go`
- Modify: `internal/credential/pki_test.go`
- Modify: `internal/runtime/vpn/runtime.go`
- Modify: `internal/admin/identity.go`
- Modify: `web/src/api/types.ts`, `web/src/pages/connection/PersonalPortal.tsx`

**Interfaces:**
- Produces:
  - `PKI.ServerCertExpiry() (time.Time, error)`
  - `PKI.RenewServerCertIfNeeded(threshold time.Duration) (bool, error)`
  - `PKI.DeviceCertExpiry(name string) (time.Time, bool, error)`
  - `vpn.Runtime` socket endpoint `GET /device/expiry?id=...` (or included in `/diagnostics` and `/api/me` `OpenVPN: { CertExpiresAt, ExpiringSoon }`)
  - `PKI.IssueProfile` renews `account` certs when `time.Until(cert.NotAfter) < 30*24*time.Hour`

- [ ] **Step 1: Write failing tests in `internal/credential/pki_test.go`**
  - `TestRenewServerCertIfNeeded`: verifies fresh 825-day cert is NOT renewed; cert expiring in < 90 days IS renewed with same CA, valid `server.crt`/`server.key` written to disk, new `NotAfter` > 800 days out.
  - `TestAccountProfileEarlyRenewal`: verifies account cert with > 30 days remaining returns same cert; account cert with < 30 days remaining is automatically re-issued with 365-day validity while preserving `CommonName`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v -run 'TestRenewServerCert|TestAccountProfileEarlyRenewal' ./internal/credential`
  - Expected: FAIL.

- [ ] **Step 3: Implement PKI renewal methods, schedule in `vpn.Runtime.RefreshCRL`, expose expiry to `/api/me` and `PersonalPortal.tsx`**
  - In `vpn.Runtime.RefreshCRL`: check `RenewServerCertIfNeeded(90 * 24 * time.Hour)` on startup and daily tick; when renewed and an OpenVPN config is active, restart the OpenVPN service safely.
  - In `PersonalPortal.tsx`: display certificate expiry date when available and show a warning `Alert` when expiring within 30 days ("个人 OpenVPN 证书将于 X 到期，请重新下载并导入新配置").

- [ ] **Step 4: Run Go & frontend verification**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/credential ./internal/runtime/vpn ./internal/admin` and `npm --prefix web run lint && npm --prefix web run build`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(pki): auto-renew expiring OpenVPN server cert and warn on client cert expiry"`

---

### Task 5: HTTPS Certificate Hot Reload

**Files:**
- Create: `internal/admin/tlsreload.go`
- Create: `internal/admin/tlsreload_test.go`
- Modify: `cmd/openvpn-admin/server.go`

**Interfaces:**
- Produces: `admin.NewCertReloader(certPath, keyPath string) (*CertReloader, error)` with `GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)`

- [ ] **Step 1: Write failing test in `internal/admin/tlsreload_test.go`**
  - `TestCertReloaderHotReload`: loads cert A, verifies `GetCertificate` returns cert A; overwrites files with cert B (with bumped mtime), verifies `GetCertificate` returns cert B without restart; overwrites with corrupted file, verifies `GetCertificate` keeps serving cert B without crashing.

- [ ] **Step 2: Run test to verify failure**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v -run TestCertReloader ./internal/admin`
  - Expected: FAIL.

- [ ] **Step 3: Implement `tlsreload.go` and wire `tls.Config{GetCertificate: reloader.GetCertificate}` in `cmd/openvpn-admin/server.go`**

- [ ] **Step 4: Run tests with `-race`**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/admin ./cmd/openvpn-admin`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(admin): support HTTPS certificate hot reload without restarting"`

---

### Task 6: Optional AES-256-GCM Encryption at Rest for LDAP Bind Password

**Files:**
- Create: `internal/secretbox/secretbox.go`
- Create: `internal/secretbox/secretbox_test.go`
- Modify: `cmd/openvpn-admin/config.go`, `cmd/openvpn-admin/bootstrap.go`
- Modify: `internal/admin/routes.go`, `internal/admin/identity.go`
- Modify: `deploy/docker/entrypoint.sh`, `deploy/docker/.env.example`, `deploy/docker/README.md`
- Modify: `web/src/pages/ldap/LDAPSettings.tsx` (show warning when encryption key is not configured)

**Interfaces:**
- Produces:
  - `secretbox.New(keyMaterial []byte) (*Box, error)` with `Encrypt(plaintext string) (string, error)` (`enc:v1:...`), `Decrypt(value string) (string, error)`, `IsEncrypted(value string) bool`
  - CLI flag `-encryption-key-file` and optional Docker `secrets/encryption-key`
  - `Options.SecretBox *secretbox.Box`
  - `GET /api/directory` adds `EncryptionConfigured bool` and `PasswordEncrypted bool`

- [ ] **Step 1: Write failing tests**
  - `internal/secretbox/secretbox_test.go`: round-trip encrypt/decrypt, wrong key fails, tampered ciphertext fails, plaintext passthrough on decrypt, `IsEncrypted` detection.
  - `internal/admin/ldap_encryption_test.go`: saving LDAP with `SecretBox` stores `enc:v1:` in `state.LDAPConfiguration` (raw password absent from DB bytes); existing plaintext LDAP still reads when key is added; encrypted LDAP fails loudly if key is missing.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v ./internal/secretbox && GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v -run TestLDAPEncryption ./internal/admin`
  - Expected: FAIL.

- [ ] **Step 3: Implement `secretbox`, wire into `cmd/openvpn-admin`, `internal/admin/identity.go`, `deploy/docker/entrypoint.sh`, and `LDAPSettings.tsx`**

- [ ] **Step 4: Run tests with `-race` and web lint/build**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/secretbox ./internal/admin ./cmd/openvpn-admin` and `npm --prefix web run lint && npm --prefix web run build`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(security): encrypt stored LDAP bind credentials with AES-256-GCM"`

---

### Task 7: Gateway Runtime Diagnostics Endpoint & Admin Self-Check Card

**Files:**
- Create: `internal/runtime/gateway/diagnostics.go`
- Create: `internal/runtime/gateway/diagnostics_test.go`
- Modify: `cmd/openvpn-gateway/server.go` (register `GET /diagnostics`)
- Modify: `internal/admin/routes.go`, `internal/admin/sessions.go` (register `GET /api/diagnostics`)
- Modify: `cmd/openvpn-admin/bootstrap.go`
- Create: `web/src/pages/sessions/GatewayDiagnostics.tsx`
- Modify: `web/src/pages/sessions/SessionsPage.tsx`, `web/src/api/types.ts`

**Interfaces:**
- Produces:
  - `type Diagnostics struct { OpenVPN OpenVPNDiag; WireGuard WireGuardDiag; Firewall FirewallDiag; Kernel KernelDiag }` (all non-secret fields: listening protocol/port, NAT enabled, server cert expiry, tun device present, wireguard interface/module ready, nftables version/device rule count/isolated count)
  - Gateway socket `GET /diagnostics`
  - Admin API `GET /api/diagnostics` (requires `ModuleSessions` or `ModuleVPN`)

- [ ] **Step 1: Write failing tests**
  - `internal/runtime/gateway/diagnostics_test.go`: verifies diagnostics collection reports NAT status, active device rule count, cert expiry, and never exposes private key material.
  - `internal/admin/diagnostics_test.go`: verifies `GET /api/diagnostics` enforces module permissions and returns structured status.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v -run TestDiagnostics ./internal/runtime/gateway ./internal/admin`
  - Expected: FAIL.

- [ ] **Step 3: Implement diagnostics collector, socket route, admin API, and `GatewayDiagnostics.tsx` card on `SessionsPage.tsx`**

- [ ] **Step 4: Run Go & frontend checks**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/runtime/gateway ./internal/admin ./cmd/openvpn-admin ./cmd/openvpn-gateway` and `npm --prefix web run lint && npm --prefix web run build`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(diagnostics): add gateway runtime self-check endpoint and admin view"`

---

### Task 8: Optional L4 Port/Protocol Resource Authorization

**Files:**
- Modify: `internal/domain/resources.go`, `internal/domain/state.go`
- Modify: `internal/policy/policy.go`
- Create: `internal/policy/ports_test.go`
- Modify: `internal/gateway/nftables.go`, `internal/gateway/policy.go`
- Create: `internal/gateway/ports_nftables_test.go`
- Modify: `internal/publish/publish.go` (extend `devicesLosingAccess` for L4 rule narrowing)
- Create: `internal/publish/ports_isolation_test.go`
- Modify: `internal/admin/routes.go` (accept/validate optional `Ports` on `POST/PUT /api/resources`, expose in state & `/api/me`)
- Modify: `web/src/api/types.ts`, `web/src/pages/resources/ResourceForm.tsx`, `web/src/pages/resources/ResourcesPage.tsx`, `web/src/pages/connection/PersonalPortal.tsx`

**Interfaces:**
- Produces:
  - `type PortRule struct { Protocol string; From uint16; To uint16 }` (`tcp` or `udp`, `1 <= From <= To <= 65535`)
  - `State.ResourcePorts map[string][]PortRule` (optional; empty = all protocols & ports)
  - `type PortDestination struct { Prefix netip.Prefix; Protocol string; From uint16; To uint16 }`
  - `DevicePolicy.PortRules []PortDestination`
  - `PolicyBatch` renders exact nftables L4 accept/reply/masquerade rules for `PortRules` while keeping existing set-based L3 rules unchanged when `PortRules` is empty

- [ ] **Step 1: Write failing tests**
  - `internal/policy/ports_test.go`: validates parsing/validation (`tcp:5432`, `tcp:8000-8080`, rejects port 0 / `From > To` / `icmp`), verifies union of L3 + L4 grants (L3 grant supersedes L4 restriction on same IP; distinct L4 grants combine cleanly).
  - `internal/gateway/ports_nftables_test.go`: verifies `PolicyBatch` emits exact `tcp dport 5432` / `udp dport 53` forward, reply, site_forward, and NAT rules, and verifies canonical digest changes whenever ports change.
  - `internal/publish/ports_isolation_test.go`: verifies narrowing from full-IP to `tcp:5432` or from `8000-8080` to `8000-8010` flags the device in `devicesLosingAccess`.

- [ ] **Step 2: Run tests to verify failure**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -v -run 'TestPort|TestL4' ./internal/policy ./internal/gateway ./internal/publish`
  - Expected: FAIL.

- [ ] **Step 3: Implement L4 domain/policy/nftables/publish/admin/web support**
  - Ensure legacy JSON without `ResourcePorts` or `PortRules` decodes cleanly with zero behavior change.
  - Validate L4 nftables batch syntax in an isolated Linux Docker container (`nft -c -f -`) in addition to unit tests!

- [ ] **Step 4: Run Go tests (`-race`), Linux `nft -c` syntax verification, and web lint/build**
  - Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/domain ./internal/policy ./internal/gateway ./internal/publish ./internal/admin ./internal/store` and `npm --prefix web run lint && npm --prefix web run build`
  - Expected: PASS.

- [ ] **Step 5: Commit**
  - `git commit -m "feat(policy): support optional L4 TCP/UDP port rules on resources"`

---

### Task 9: Frontend Route Lazy Loading & Bundle Code Splitting + Final Full Verification

**Files:**
- Modify: `web/src/app/App.tsx`
- Modify: `web/src/app/adminRoutes.ts`
- Modify: `web/vite.config.ts`
- Modify: `docs/operations/deployment.md`, `deploy/docker/README.md` (document `-trusted-proxies`, `-encryption-key-file`, session persistence, HTTPS hot reload, L4 ports)

**Interfaces:**
- Consumes: all page components in `web/src/pages/`
- Produces: lazy-loaded route chunks with `Suspense` fallback and vendor chunk splitting

- [ ] **Step 1: Convert `PersonalConnectionPage`, `AdminLayout`, and all `adminRoutes` page imports to `React.lazy` with clean loading fallback**
- [ ] **Step 2: Configure `build.rollupOptions.output.manualChunks` in `web/vite.config.ts` (split `react`, `antd`, icons/vendor cleanly)**
- [ ] **Step 3: Run frontend lint, format:check, and production build; verify personal portal initial chunk size drops significantly**
- [ ] **Step 4: Update operational docs and run full repository verification suite**
  - `gofmt -l`, `go test ./...`, `go vet ./...`, `go build ./cmd/openvpn-admin ./cmd/openvpn-gateway`
  - `go test -race ./internal/store` against real PostgreSQL container
  - `npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`
  - Full Docker build + `python3 deploy/docker/tests/smoke.py openvpn-management:docker-test --db all`
- [ ] **Step 5: Commit**
  - `git commit -m "perf(web): split portal and admin routes with lazy loading"`
