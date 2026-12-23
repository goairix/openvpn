# Platform Capabilities Phase 3 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver Phase 3 (FR-008 dual-protocol multi-device named credentials, FR-009 session history + cached Prometheus `/metrics`, and FR-010 dual-protocol controlled Split DNS) with seamless legacy migration, SQLite + PostgreSQL parity, and independent review.

**Architecture:** Extend `domain.Device` (`CreatedAt`) and `domain.State` (`MaxDevicesPerProtocol`) without breaking existing single-device bindings; enforce OpenVPN Split DNS pairing only on save (`ValidateSplitDNS`) while keeping `Normalize()` upgrade-safe and adding nil-normalized WireGuard `SplitDNS`/`SplitDNSDomains` verified against L3/`udp:53` grants; add migration `003_session_history.sql` with a 30s background sampler that feeds both `session_history` and an in-memory Prometheus `/metrics` snapshot (zero gateway RPC amplification per scrape).

**Tech Stack:** Go 1.26 (stdlib, SQLite `modernc.org/sqlite`, PostgreSQL `pgx/v5`), React 19, TypeScript 5.9, Vite 7, Ant Design 6.

**Spec:** [docs/superpowers/specs/2026-12-23-platform-capabilities-design.md](../specs/2026-12-23-platform-capabilities-design.md)

## Global Constraints

- Zero new Go or npm dependencies.
- Existing single-device users (`AccountProfile == true`, `Name == ""`) must keep their exact `DeviceID`, certificates/keys, and tunnel IPs with zero disruption.
- Lowering `MaxDevicesPerProtocol` must never cause `ValidateVPNs()` to fail; enforce cap strictly at new-device creation time.
- `DELETE /api/me/devices/{id}` and `DELETE /api/users/{id}/devices/{deviceId}` must enforce `device.SiteID == ""` and strict user ownership to prevent IDOR.
- OpenVPN `instance.Normalize()` / `Render()` must stay backward-compatible for on-disk configs during upgrades; WireGuard Split DNS must normalize empty slices to `nil` for `Verify()` equality and accurately warn users that only macOS/iOS official WireGuard clients perform true per-domain Split DNS.
- `/metrics` must be disabled by default (`-metrics-addr=""`), require >=16-byte Bearer token when `-metrics-token-file` is set, and serve strictly from cached memory snapshots.

---

### Task 1: Dual-Protocol Multi-Device Named Credentials Backend (FR-008)

**Files:**
- Modify: `internal/domain/state.go` (`Device.CreatedAt`, `State.MaxDevicesPerProtocol`, `EffectiveMaxDevicesPerProtocol`)
- Modify: `internal/credential/service.go` (`DownloadForUserDevice`)
- Modify: `internal/credential/wireguard.go` (`DownloadWireGuardDevice`, `WireGuardDeviceRoutesNeedUpdate`)
- Modify: `internal/admin/routes.go`, `internal/admin/access.go`, `internal/admin/session_realm.go`, `internal/admin/identity.go`, `internal/admin/wireguard.go`, `internal/admin/users.go`, `internal/admin/sessions.go`, `internal/admin/mfa.go`, `internal/admin/audit.go`
- Create: `internal/admin/devices.go` & `internal/admin/devices_test.go`

- [ ] **Step 1: Extend domain & credential services for multi-device named issuance and per-device route checks**
- [ ] **Step 2: Add `/api/me/devices`, `DELETE /api/me/devices/{id}`, `DELETE /api/users/{id}/devices/{deviceId}`, empty-body compatibility on legacy download endpoints, `DeviceName` in sessions/peers, and `MaxDevicesPerProtocol` in security policy**
- [ ] **Step 3: Write regression tests covering seamless legacy migration, cap enforcement, lowered cap not breaking `ValidateVPNs`, and IDOR prevention; run `-race` and commit**

---

### Task 2: Dual-Protocol Controlled Split DNS Backend & `AGENTS.md` Update (FR-010)

**Files:**
- Modify: `AGENTS.md` (align personal config Split DNS description)
- Modify: `internal/instance/config.go` (`ValidateSplitDNS`) & `internal/instance/config_test.go`
- Modify: `internal/admin/config.go` & `internal/runtime/vpn/runtime.go` (call `ValidateSplitDNS` on preview/save only)
- Modify: `internal/domain/wireguard.go` (`SplitDNS`, `SplitDNSDomains`, normalization to `nil`, validation) & `internal/domain/wireguard_test.go`
- Modify: `internal/application/wireguard.go` (normalize `SplitDNS`/`SplitDNSDomains`)
- Modify: `internal/policy/policy.go` (`UserCanAccessDNS` checking L3 or `udp:53` L4 access)
- Modify: `internal/runtime/wireguard/profile.go` & `internal/runtime/wireguard/profile_test.go` (site exclusion, authorized DNS emission)
- Modify: `internal/credential/wireguard.go` & `internal/admin/devices.go` & `internal/admin/identity.go` (`IncludeDNS`, `CanIncludeDNS`, deterministic 409)
- Create: `internal/admin/split_dns_test.go`

- [ ] **Step 1: Add upgrade-safe `instance.ValidateSplitDNS` for OpenVPN and `SplitDNS`/`SplitDNSDomains` for WireGuard**
- [ ] **Step 2: Wire L3/`udp:53` authorization check, deterministic 409 rejection, and `runtime/wireguard` profile validation**
- [ ] **Step 3: Write tests (OpenVPN legacy `VerifyConfig` compatibility, WG `nil` vs `[]` equality, L4 `tcp:443` rejection vs `udp:53` pass, site exclusion) and commit**

---

### Task 3: Session History (`003_session_history.sql`), 30s Sampler & Cached Prometheus `/metrics` (FR-009)

**Files:**
- Create: `internal/store/migrations/003_session_history.sql`
- Create: `internal/store/migrations/postgres/003_session_history.sql`
- Modify: `internal/store/store.go` & `internal/store/postgres.go` (register `003`)
- Modify: `internal/domain/repository.go` (`SessionHistoryRecord`, `SessionHistoryFilter`, `SessionHistoryStore`)
- Create: `internal/store/history.go` & `internal/store/history_test.go`
- Modify: `internal/application/service.go` (expose `SessionHistoryStore()`)
- Create: `internal/admin/history_metrics.go` & `internal/admin/history_metrics_test.go`
- Modify: `internal/admin/routes.go` & `internal/admin/access.go` (`GET /api/sessions/history`)
- Modify: `cmd/openvpn-admin/config.go`, `cmd/openvpn-admin/bootstrap.go`, `cmd/openvpn-admin/server.go` (`-metrics-addr`, `-metrics-token-file`, `-history-retention-days`, sampler loop & graceful shutdown)

- [ ] **Step 1: Add `003_session_history.sql` and `SessionHistoryStore` implementation + SQLite/PostgreSQL contract tests**
- [ ] **Step 2: Implement 30s `SessionTracker` (OpenVPN + WireGuard delta tracking, restart recovery via `last_seen_at`, RPC error tolerance, retention cleanup) and cached Prometheus `/metrics` handler**
- [ ] **Step 3: Wire CLI flags, >=16-byte token validation, and graceful shutdown; run `-race` tests and commit**

---

### Task 4: Phase 3 Frontend UI & Online Admin Guide Sync

**Files:**
- Modify: `web/src/api/types.ts` (multi-device, Split DNS, session history types)
- Modify: `web/src/pages/connection/useConnectionActions.ts`, `PersonalPortal.tsx`, `PersonalConnectionPage.tsx`, `AdminConnectionPage.tsx`, `web/src/pages/wireguard/WireGuardDownload.tsx` (named devices, add/download/QR/revoke per device, optional Split DNS checkbox with OS accuracy warning)
- Modify: `web/src/pages/wireguard/WireGuardSettings.tsx` (Split DNS server & domain configuration)
- Modify: `web/src/pages/security/SecurityPage.tsx` (`MaxDevicesPerProtocol` control)
- Modify: `web/src/pages/accounts/UserDetails.tsx` (user devices list & per-device revoke)
- Modify: `web/src/pages/sessions/SessionsPage.tsx` (`DeviceName` column +「连接历史」tab)
- Modify: `web/src/pages/guide/AdminGuidePage.tsx` (document multi-device, session history, `/metrics`, dual-protocol Split DNS)

- [ ] **Step 1: Implement multi-device & Split DNS controls in personal/admin connection portals and WireGuard/Security/Accounts pages**
- [ ] **Step 2: Implement Session History tab in `SessionsPage.tsx` and update `AdminGuidePage.tsx`**
- [ ] **Step 3: Run `format:check`, `lint`, `build`, and commit**

---

### Task 5: Phase 3 Dual-DB Verification & Independent Security Review

- [ ] **Step 1: Run full `go test -race ./...`, `go vet ./...`, dual builds, and real PostgreSQL 17 `internal/store -race` (including `003_session_history.sql` and `SessionHistoryStore`)**
- [ ] **Step 2: Run independent `research` security & concurrency reviewer across Phase 3 diff and fix all findings**
