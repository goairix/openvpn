# Platform Capabilities Phase 2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver Phase 2 (FR-005 TOTP 2FA + OIDC SSO + security policy, FR-006 lock-free scheduled LDAP auto-sync with auto-revoke, and FR-007 multi-dimensional audit filter/export + SSRF-hardened Webhook alerting) across SQLite, PostgreSQL, Go backend, and React frontend.

**Architecture:** Introduce ordered SQL migrations (`001_initial.sql`, `002_audit_and_mfa.sql`) keeping MFA replay/challenge state in dedicated SQL tables so 2FA logins never bump `desired_policies.version`; build pure-Go `internal/auth` (RFC 6238 TOTP, OIDC PKCE/JWKS, shared SSRF-safe HTTP client) and `internal/notify` (bounded async webhook dispatcher with per-event cooldowns); decouple LDAP network `Fetch` from `app.mutation.Lock()`; and expose SuperAdmin-gated security/OIDC/alert pages plus user 2FA and audit export UIs in `web/`.

**Tech Stack:** Go 1.26 (stdlib `crypto/hmac`, `crypto/rsa`, `crypto/ecdsa`, `crypto/sha256`, `encoding/csv`, `net/http`, SQLite `modernc.org/sqlite`, PostgreSQL `pgx/v5`), React 19, TypeScript 5.9, Vite 7, Ant Design 6 (`QRCode`).

**Spec:** [docs/superpowers/specs/2026-12-23-platform-capabilities-design.md](../specs/2026-12-23-platform-capabilities-design.md)

## Global Constraints

- Work only in main repository checkout; do not create a Git worktree.
- Zero new Go or npm dependencies (pure-Go TOTP, OIDC, SSRF guard, Webhook dispatcher; Ant Design built-in `<QRCode>`).
- Never persist plaintext TOTP secrets, OIDC `ClientSecret`, or Webhook `Secret`; require `-encryption-key-file` (`SecretBox != nil`) and return `409` otherwise.
- Both SQLite and PostgreSQL must pass ordered migration (`001` -> `002`), fixed-width UTC audit filtering, and `MFAStore` race contracts.
- Never bump `desired_policies.version` on 2FA login or challenge attempts.

## Review Focus

1. **OIDC cross-site callback & account takeover**: OIDC transaction cookie must use `SameSite=Lax` + `HttpOnly` + `SecretBox` AEAD, callback must enforce `len(matches) == 1` (plus `email_verified == true` when `UsernameClaim == "email"`), redirect only to literal `"/"`/`"/admin"`/`"/?mfa=1"`/`"/admin?mfa=1"`, and never auto-create accounts or grant admin roles.
2. **Concurrent TOTP / recovery-code replay**: Two parallel `POST /api/session/totp` calls with the same 6-digit code or recovery code must allow only one to succeed inside an atomic SQL transaction, never touching `desired_policies`.
3. **SSRF & secret exfiltration**: Both OIDC outbound calls and Webhook deliveries must disable redirects (`http.ErrUseLastResponse`), validate resolved IPs with `ip.Unmap()` blocking loopback/link-local/metadata/unspecified/multicast/broadcast, cap response sizes, and require re-entering Webhook `Secret` if `URL` changes.
4. **LDAP network I/O lock contention**: Scheduled/manual LDAP `Fetch` must execute outside `app.mutation.Lock()` under a dedicated `syncMu` so slow LDAP servers never freeze write APIs or the 5s `Reconcile()` loop; disabled users must have web sessions invalidated as well as devices revoked.
5. **Audit timestamp lexicographical boundary & CSV formula injection**: Fixed-width UTC (`2006-01-02T15:04:05.000000000Z`) for all audit writes plus legacy normalization on store open; CSV cells trimmed of leading whitespace/newlines before checking `=`, `+`, `-`, `@`, `\t`, `\r`, `\n`.

---

### Task 1: Ordered Migrations (`002_audit_and_mfa.sql`), Fixed-Width Audit Timestamps & Audit Filter/Export (FR-007 Part 1)

**Files:**
- Create: `internal/store/migrations/002_audit_and_mfa.sql`
- Create: `internal/store/migrations/postgres/002_audit_and_mfa.sql`
- Modify: `internal/store/store.go` (ordered migration runner, fixed-width audit timestamp, legacy timestamp normalization)
- Modify: `internal/store/postgres.go` (ordered migration runner, legacy timestamp normalization)
- Modify: `internal/store/audit_prune.go` (`AuditFilter`, `AuditQuery` for SQLite & PostgreSQL)
- Modify: `internal/store/audit_prune_test.go` (fixed-width boundary & filter tests on SQLite + PostgreSQL)
- Modify: `internal/admin/routes.go` & `internal/admin/access.go` (register `GET /api/audit/export` under `ModuleAudit`)
- Modify: `internal/admin/audit.go` (multi-filter `readAudit` + streaming CSV/JSON `exportAudit` with formula injection guard)
- Create: `internal/admin/audit_export_test.go`

- [ ] **Step 1: Add `002_audit_and_mfa.sql` for SQLite and PostgreSQL and wire ordered migration runner + fixed-width audit timestamps**
- [ ] **Step 2: Implement `Store.AuditQuery` and write SQLite + PostgreSQL boundary tests**
- [ ] **Step 3: Implement `GET /api/audit` filters & `GET /api/audit/export` CSV/JSON + formula-injection tests**
- [ ] **Step 4: Run `go test -race ./internal/store ./internal/admin` and commit**

---

### Task 2: Pure-Go `internal/auth` (SSRF Guard, TOTP, OIDC) & Durable SQL `MFAStore` (FR-005 Core)

**Files:**
- Create: `internal/auth/netguard.go` & `internal/auth/netguard_test.go`
- Create: `internal/auth/totp.go` & `internal/auth/totp_test.go`
- Create: `internal/auth/oidc.go` & `internal/auth/oidc_test.go`
- Modify: `internal/domain/state.go` (`SecurityPolicy`, `OIDCConfig`, `AlertWebhook`)
- Modify: `internal/domain/repository.go` (`MFARecord`, `MFAChallenge`, `MFAStore`)
- Create: `internal/store/mfa.go` & `internal/store/mfa_test.go`

- [ ] **Step 1: Implement SSRF-safe HTTP client (`internal/auth/netguard.go`) with IPv4/IPv6-unmap + no-redirect tests**
- [ ] **Step 2: Implement RFC 6238 TOTP & ≥64-bit recovery codes (`internal/auth/totp.go`) with vector tests**
- [ ] **Step 3: Implement OIDC Discovery/PKCE/JWKS RS256+ES256 verification (`internal/auth/oidc.go`) with mock IdP tests**
- [ ] **Step 4: Implement `domain.MFAStore` in `internal/store/mfa.go` with atomic replay protection & SQLite/PostgreSQL contract tests**
- [ ] **Step 5: Run `go test -race ./internal/auth ./internal/store ./internal/domain` and commit**

---

### Task 3: Admin API for TOTP 2FA, `RequireAdminMFA`, OIDC SSO & Security Policy (FR-005 API)

**Files:**
- Create: `internal/admin/mfa.go` & `internal/admin/mfa_test.go`
- Create: `internal/admin/oidc.go` & `internal/admin/oidc_test.go`
- Modify: `internal/admin/routes.go`, `internal/admin/access.go`, `internal/admin/session_realm.go`, `internal/admin/users.go`, `internal/admin/audit.go`
- Modify: `internal/application/service.go` (expose `MFAStore()`)

- [ ] **Step 1: Implement `/api/me/mfa/*`, `POST /api/session/totp`, `DELETE /api/users/{id}/mfa`, `GET/PUT /api/security/policy`, and `MFASetupRequired` route guard**
- [ ] **Step 2: Implement `GET /api/auth/providers`, `GET /api/auth/oidc/start`, `GET /api/auth/oidc/callback`, `GET/PUT /api/auth/oidc`, `POST /api/auth/oidc/test`**
- [ ] **Step 3: Hook `DeleteUser` MFA cleanup and `Reconcile` expired challenge purge; add audit labels**
- [ ] **Step 4: Run `go test -race ./internal/admin` (including concurrent TOTP replay & OIDC ambiguity tests) and commit**

---

### Task 4: Webhook Alerting Engine (`internal/notify`) & Lock-Free Scheduled LDAP Auto-Sync (FR-006 & FR-007 Part 2)

**Files:**
- Create: `internal/notify/webhook.go` & `internal/notify/webhook_test.go`
- Create: `internal/admin/alerts.go` & `internal/admin/alerts_test.go`
- Modify: `internal/directory/ldap.go` & `internal/directory/directory.go` (`SyncIntervalMinutes`, `ApplySnapshot`)
- Modify: `internal/admin/identity.go`, `internal/admin/routes.go`, `internal/admin/access.go`, `internal/admin/audit.go` (`runDirectorySync`, `DirectorySyncStatus`, `ScheduledSync`, alert hooks)
- Create: `internal/admin/directory_sync_test.go`
- Modify: `cmd/openvpn-admin/bootstrap.go` & `cmd/openvpn-admin/server.go` (start webhook dispatcher & dynamic LDAP sync loop)

- [ ] **Step 1: Implement `internal/notify` webhook dispatcher (5 formats, HMAC signature, SSRF/no-redirect, async queue, retries, per-event cooldowns) + tests**
- [ ] **Step 2: Implement `GET/PUT /api/alerts`, `POST /api/alerts/test`, and wire alert emissions on publish failure, isolation, role change, gateway health transition, cert expiry, and LDAP sync failure**
- [ ] **Step 3: Split `directory.Fetch` vs `ApplySnapshot`, implement lock-free `runDirectorySync` + `DirectorySyncStatus` + scheduled sync loop + tests**
- [ ] **Step 4: Run `go test -race ./...`, `go vet ./...`, dual binary builds, and commit**

---

### Task 5: Phase 2 Frontend UI & Online Admin Guide Sync

**Files:**
- Modify: `web/src/api/types.ts`, `web/src/app/adminRoutes.ts`, `web/src/layout/Navigation.tsx` (`superAdminOnly` support, `/admin/security` route)
- Modify: `web/src/auth/SessionProvider.tsx`, `web/src/pages/login/LoginPage.tsx` (OIDC button, TOTP step, `MFASetupRequired` gate)
- Create: `web/src/pages/connection/MFASettingsModal.tsx`
- Modify: `web/src/pages/connection/PersonalPortal.tsx`, `web/src/pages/connection/PersonalConnectionPage.tsx`, `web/src/pages/connection/AdminConnectionPage.tsx`, `web/src/pages/accounts/UserDetails.tsx`
- Create: `web/src/pages/security/SecurityPage.tsx` (Security Policy, OIDC Settings, Webhook Alerts tabs)
- Modify: `web/src/pages/ldap/LDAPSettings.tsx` (sync interval selector + sync status card)
- Modify: `web/src/pages/audit/AuditPage.tsx` & `web/src/pages/audit/AuditLog.tsx` (filters + CSV/JSON export)
- Modify: `web/src/pages/guide/AdminGuidePage.tsx` (document 2FA, OIDC, LDAP auto-sync, audit export, webhooks)

- [ ] **Step 1: Wire 2FA setup/verify/disable modal, forced 2FA gate, OIDC login button, and SuperAdmin MFA reset**
- [ ] **Step 2: Build `/admin/security` page (SuperAdmin only), LDAP auto-sync UI, and audit filters/export UI**
- [ ] **Step 3: Sync `AdminGuidePage.tsx`, run `format:check`, `lint`, `build`, and commit**

---

### Task 6: Phase 2 Dual-DB Verification & Independent Security Review

- [ ] **Step 1: Run real PostgreSQL 17 `internal/store -race` tests covering `002_audit_and_mfa.sql`, `AuditQuery`, and `MFAStore`**
- [ ] **Step 2: Run full Go `-race ./...`, `go vet ./...`, dual builds, and frontend build**
- [ ] **Step 3: Run independent `research` security & architecture reviewer across Phase 2 diff and fix all findings**
