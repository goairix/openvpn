# Platform Capabilities Phase 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver Phase 1 (FR-001 WireGuard QR code import, FR-002 local self-password change + forced password change on next login, FR-003 time-limited grants with automatic Reconcile expiry, and FR-004 module-clipped Policy Simulator) with zero DB schema migrations and full Go + React + dual-DB test coverage.

**Architecture:** Extend `domain.User` (`MustChangePassword`) and `domain.Grant` (`ExpiresAt`) with backward-compatible JSON tags; add atomic session rotation to `domain.SessionStore`/`store.Store`; integrate batched grant expiry into the existing 5-second `app.Reconcile()` loop; add a pure-Go `policy.SimulateAccess()` engine clipped by module permissions in `internal/admin`; and wire Ant Design 6 UI components (`QRCode`, forced-password-change gate, TTL picker, simulator tab, and updated online guide) in `web/`.

**Tech Stack:** Go 1.26 (stdlib + `golang.org/x/crypto/bcrypt`, SQLite `modernc.org/sqlite`, PostgreSQL `pgx/v5`), React 19, TypeScript 5.9, Vite 7, Ant Design 6 (`QRCode`, `DatePicker`, `Tabs`, `Modal`).

**Spec:** [docs/superpowers/specs/2026-12-23-platform-capabilities-design.md](../specs/2026-12-23-platform-capabilities-design.md)

## Global Constraints

- Work only in main repository checkout; do not create a Git worktree.
- Zero new Go or npm dependencies (reuse Ant Design 6 built-in `<QRCode>` and existing Go packages).
- Zero DB schema migrations in Phase 1; SQLite and PostgreSQL `SessionStore` contracts must both pass.
- Preserve strict module clipping on all admin API responses (`managementView` boundary) and `AGENTS.md` default-deny / no-secret-leakage invariants.
- Every task must run `gofmt`, relevant `go test -race`, and (for frontend) `npm --prefix web run format:check`, `lint`, and `build`; keep commits small and focused.

## Review Focus

1. **Concurrent `GET /api/me` polling during `PUT /api/me/password`**: If password hash updates in `state` before session hash rotates, a concurrent `GET /api/me` (which does not hold `a.mutation.Lock()`) could see a hash mismatch and log out the active browser. Test concurrent/immediate post-change requests with rotated session + verify other device sessions are invalidated.
2. **`SetUserResources` silently stripping Grant TTL**: Updating a user's direct resource list via `PUT /api/users/{id}/resources` previously deleted and recreated all `UserSubject` grants without `ExpiresAt`, turning temporary grants permanent. Pin with a dedicated regression test verifying retained resources keep their `ExpiresAt` while expired ones are omitted.
3. **Restricted session deadlock in `SessionProvider.tsx`**: Returning `403 PASSWORD_CHANGE_REQUIRED` on `/api/me` while `SessionProvider` requires `me` to exit loading traps the user on an error screen with polling loops. Pin with backend tests on `GET /api/session` returning `MustChangePassword` + route guard returning `403` with `Code: "PASSWORD_CHANGE_REQUIRED"`, plus frontend handling before `/api/me`.
4. **Cross-module data leakage in `POST /api/policy/simulate`**: A `ModuleResources`-only admin (without `ModuleAccounts` and not `SuperAdmin`) must never receive `TunnelIP`, `DeviceID`, `Isolated`, `SourceDisabled`, or `NeedsReview`, and a `ModuleSessions`-only admin must receive `403`. Pin with explicit permission & response-clipping tests.
5. **QR Code capacity overflow and redundant profile POST**: Ant Design `<QRCode>` defaults to `errorLevel="M"` (2,331-byte cap); must explicitly pass `errorLevel="L"`, guard >2,900 UTF-8 bytes with a clear fallback, clear private config state on modal close/unmount, and download `.conf` from in-memory text without a second `POST /api/me/wireguard/profile`.

---

### Task 1: Atomic Session Rotation & Local Self-Password Change / Forced Change (FR-002 Backend)

**Files:**
- Modify: `internal/domain/state.go:9-28` (`User.MustChangePassword`)
- Modify: `internal/domain/repository.go:18-24` (`SessionStore.RotateUserSession`)
- Modify: `internal/store/sessions.go` (`RotateUserSession` SQLite + PostgreSQL implementation)
- Test: `internal/store/sessions_test.go`
- Modify: `internal/application/accounts.go` (`CreateAccountWithOptions`, `ResetPasswordWithOptions`, `ChangeOwnPassword`)
- Test: `internal/application/accounts_test.go`
- Modify: `internal/admin/session_realm.go` (allow `PUT /api/me/password` in `personalRoute`)
- Modify: `internal/admin/session_store.go` (`rotateUserSession`)
- Modify: `internal/admin/routes.go` (`ManagementStore`, `failCode`, `MustChangePassword` guard, `GET/POST /api/session`, `PUT /api/me/password`, `POST /api/users`, `PUT /api/users/{id}/password`)
- Modify: `internal/admin/audit.go` (render `account.password.change`)
- Create: `internal/admin/password_change_test.go`

**Interfaces:**
- Consumes: existing `domain.SessionStore`, `application.ValidateLocalPassword`, `admin.loginLimiter`.
- Produces:
  - `domain.User.MustChangePassword bool` (`json:",omitempty"`)
  - `domain.SessionStore.RotateUserSession(ctx context.Context, userID string, replacement domain.SessionRecord) error`
  - `(*application.Service).CreateAccountWithOptions(ctx context.Context, actor, username, displayName, password string, mustChange bool) (domain.User, error)`
  - `(*application.Service).ResetPasswordWithOptions(ctx context.Context, actor, id, password string, mustChange bool) error`
  - `(*application.Service).ChangeOwnPassword(ctx context.Context, userID, currentPassword, newPassword string) (string, error)`
  - HTTP `PUT /api/me/password` -> `200 {"CSRF": "<new>", "User": <User>}`
  - HTTP `GET /api/session` & `POST /api/session` -> includes `"MustChangePassword": bool`
  - HTTP `403 {"Error": "请先修改初始密码", "Code": "PASSWORD_CHANGE_REQUIRED"}` when restricted user hits any route outside `GET /api/session`, `DELETE /api/session`, `PUT /api/me/password`.

- [ ] **Step 1: Write failing store & application tests for session rotation and self-password change**

In `internal/store/sessions_test.go`, add `TestStoreRotateUserSession` asserting:
- Two existing sessions for `local:alice` + one session for `local:bob` are saved.
- `RotateUserSession(ctx, "local:alice", replacement)` atomically removes both old sessions for `local:alice`, inserts `replacement`, and leaves `local:bob`'s session untouched.
In `internal/application/accounts_test.go`, add `TestSelfChangePasswordAndMustChange` asserting:
- `CreateAccountWithOptions(..., true)` persists `MustChangePassword == true`.
- `ChangeOwnPassword` rejects wrong current password, rejects identical new password, rejects weak password (<8 chars), rejects LDAP account (`Source != ""`), and on valid input updates hash, clears `MustChangePassword = false`, and appends `account.password.change` audit event.
- `ResetPasswordWithOptions(..., true)` sets `MustChangePassword = true`.

- [ ] **Step 2: Run store and application tests to verify they fail**

Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test ./internal/store ./internal/application -run 'TestStoreRotateUserSession|TestSelfChangePasswordAndMustChange'`
Expected: FAIL with undefined symbols (`RotateUserSession`, `MustChangePassword`, `ChangeOwnPassword`).

- [ ] **Step 3: Implement domain, store, and application changes**

- Add `MustChangePassword bool \`json:",omitempty"\`` to `domain.User` in `internal/domain/state.go`.
- Add `RotateUserSession(ctx context.Context, userID string, replacement SessionRecord) error` to `domain.SessionStore` in `internal/domain/repository.go`.
- Implement `(*Store).RotateUserSession` in `internal/store/sessions.go` inside a single SQL transaction (`DELETE FROM sessions WHERE user_id = ?` then `INSERT INTO sessions ...`).
- Implement `CreateAccountWithOptions`, `ResetPasswordWithOptions`, and `ChangeOwnPassword` in `internal/application/accounts.go` (keeping `CreateAccount` and `ResetPassword` delegating with `mustChange=false`).

- [ ] **Step 4: Run store and application tests with `-race`**

Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/store ./internal/application`
Expected: PASS.

- [ ] **Step 5: Write failing admin API tests in `internal/admin/password_change_test.go`**

Test cases:
- `TestMustChangePasswordGuardAndSelfChangeFlow`: admin creates user with `MustChangePassword: true`; user logs in -> `POST /api/session` and `GET /api/session` return `MustChangePassword: true`; `GET /api/me` and `GET /api/state` return `403` with `Code == "PASSWORD_CHANGE_REQUIRED"`; `PUT /api/me/password` succeeds, returns new `CSRF` and rotated cookie, clears `MustChangePassword`, and subsequent `GET /api/me` with new cookie + new CSRF returns `200`.
- `TestChangeOwnPasswordInvalidatesOtherSessionsKeepsCurrent`: user logs in on Session A (personal) and Session B (personal); Session A calls `PUT /api/me/password`; Session A with rotated cookie/CSRF succeeds on `GET /api/me`, while Session B returns `401`; old Session A cookie also returns `401`.
- `TestChangeOwnPasswordRejectsLDAPAndRateLimitsWrongPassword`: LDAP user gets `400`; repeated wrong `CurrentPassword` triggers `429`.
- `TestAuditRendersAccountPasswordChange`: `auditEntries` renders `account.password.change` with Chinese label `"修改个人密码"`.

- [ ] **Step 6: Implement admin API routes, guard, session rotation, and audit label**

- Update `internal/admin/session_realm.go` (`personalRoute` includes `"PUT /api/me/password"`).
- Add `rotateUserSession` in `internal/admin/session_store.go` (uses `a.sessionStore.RotateUserSession` when present, or replaces under `a.mu.Lock()` in memory fallback).
- In `internal/admin/routes.go`:
  - Extend `ManagementStore` with `CreateAccountWithOptions`, `ResetPasswordWithOptions`, `ChangeOwnPassword`.
  - Add `failCode(w http.ResponseWriter, status int, code string, err error)` emitting `{"Error": err.Error(), "Code": code}`.
  - In `app.route`: after loading `user`, if `user.MustChangePassword` and `pattern` is not `"GET /api/session"`, `"DELETE /api/session"`, or `"PUT /api/me/password"`, respond with `failCode(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", errors.New("请先修改初始密码"))`.
  - Add `"MustChangePassword": user.MustChangePassword` to `GET /api/session` and `POST /api/session` payloads.
  - Register `a.route("PUT /api/me/password", a.changeOwnPassword)`: rate-limit wrong current password via `a.limiter`, call `ChangeOwnPassword`, generate fresh token & CSRF, call `rotateUserSession` before writing cookie & `200 {"CSRF": newCSRF, "User": updatedUser}`.
  - Support optional `MustChangePassword bool` in `createUser` and `resetPassword`.
- Add `"account.password.change"` decoding case in `internal/admin/audit.go`.

- [ ] **Step 7: Run full Go tests for Task 1 and commit**

Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/domain ./internal/store ./internal/application ./internal/admin`
Expected: PASS.
Commit:
```bash
git add internal/domain/ internal/store/ internal/application/ internal/admin/
git commit -m "feat(auth): add local self-password change, forced change gate, and session rotation"
```

---

### Task 2: Time-Limited Grants (Grant TTL), `SetUserResources` Preservation & Reconcile Auto-Expiry (FR-003 Backend)

**Files:**
- Modify: `internal/domain/state.go:95-110` (`Grant.ExpiresAt`, `SameKey`, `IsExpired`)
- Modify: `internal/policy/policy.go` (`State.Now`, filter expired grants in `indexGrants`, `UserResources`, `UserResourcesAt`)
- Test: `internal/policy/policy_test.go`
- Modify: `internal/application/users.go` (`SetUserResources` preserves retained `ExpiresAt`, add `ExpireGrants`)
- Test: `internal/application/users_test.go`
- Modify: `internal/admin/routes.go` (`ManagementStore.ExpireGrants`, `grant` TTL validation & upsert by key, `revokeGrant` delete by key, `Reconcile` calls `ExpireGrants` before `PublishLatest`)
- Modify: `internal/admin/users.go` (`userDetail` filters expired grants)
- Modify: `internal/admin/access.go` (`managementView` filters expired grants)
- Modify: `internal/admin/audit.go` (render `grant.expire`)
- Create: `internal/admin/grant_ttl_test.go`

**Interfaces:**
- Consumes: `domain.Grant`, `policy.BuildSnapshot`, `app.Reconcile`.
- Produces:
  - `domain.Grant.ExpiresAt *time.Time` (`json:",omitempty"`)
  - `(domain.Grant).SameKey(other domain.Grant) bool`
  - `(domain.Grant).IsExpired(now time.Time) bool`
  - `policy.State.Now time.Time`
  - `policy.UserResourcesAt(state domain.State, user domain.User, now time.Time) ([]Resource, error)`
  - `(*application.Service).ExpireGrants(ctx context.Context, now time.Time) (int, error)`
  - HTTP `POST /api/grants` accepts optional `ExpiresAt` (RFC3339, must be `> now` and `<= now + 365d`).

- [ ] **Step 1: Write failing policy & application tests for Grant TTL**

In `internal/policy/policy_test.go`, add `TestBuildSnapshotIgnoresExpiredGrants` verifying:
- Active grant (`ExpiresAt = now + 1h`) is included in `BuildSnapshot` and `UserResourcesAt`.
- Expired grant (`ExpiresAt = now - 1s` and `ExpiresAt = now`) is excluded from both `BuildSnapshot` and `UserResourcesAt`.
In `internal/application/users_test.go`, add:
- `TestSetUserResourcesPreservesGrantTTL`: Alice has temporary grant on `res-a` (`ExpiresAt = +2h`) and expired grant on `res-old` (`ExpiresAt = -1m`); calling `SetUserResources(ctx, actor, "local:alice", []string{"res-a", "res-b"})` keeps `res-a`'s exact `ExpiresAt`, adds permanent `res-b`, and drops `res-old`.
- `TestExpireGrantsBatchesAndNoOpsWhenNoneExpired`: returns `0` without bumping `Latest().Version` when no grants are expired; removes 2 expired grants in a single `Commit` (+1 version, 1 `grant.expire` audit entry) while preserving non-expired & permanent grants.

- [ ] **Step 2: Run policy and application tests to verify they fail**

Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test ./internal/policy ./internal/application -run 'TestBuildSnapshotIgnoresExpiredGrants|TestSetUserResourcesPreservesGrantTTL|TestExpireGrants'`
Expected: FAIL with undefined `ExpiresAt` / `ExpireGrants`.

- [ ] **Step 3: Implement domain, policy, and application Grant TTL logic**

- In `internal/domain/state.go`: add `ExpiresAt *time.Time \`json:",omitempty"\`` to `Grant`, plus `SameKey(other Grant) bool` and `IsExpired(now time.Time) bool` (`g.ExpiresAt != nil && !g.ExpiresAt.After(now)`).
- In `internal/policy/policy.go`: add `Now time.Time` to `policy.State`; in `indexGrants`, default zero `Now` to `time.Now()` and skip expired grants; add `UserResourcesAt(state, user, now)` and have `UserResources` delegate with `time.Now()`.
- In `internal/application/users.go`: update `SetUserResources` to capture existing non-expired `ExpiresAt` per resource ID before replacing, and restore it on retained resources; implement `ExpireGrants(ctx, now)` checking `s.State(ctx)` first so it performs zero writes when nothing is expired.

- [ ] **Step 4: Write failing admin API & Reconcile tests in `internal/admin/grant_ttl_test.go`**

Test cases:
- `TestGrantTTLValidationAndUpsert`: rejects past `ExpiresAt` (400), rejects `>365d` `ExpiresAt` (400), allows creating temporary grant, allows updating same `(Kind, SubjectID, ResourceID)` to a different `ExpiresAt` or permanent (`nil`) without duplicating rows, and `DELETE /api/grants` without `ExpiresAt` revokes it cleanly.
- `TestReconcileExpiresGrantsAndPublishesSnapshot`: after a short-lived grant passes `ExpiresAt`, `app.Reconcile(ctx)` removes it from state, publishes a new policy version without that destination, and records `grant.expire` audit entry rendered cleanly in `auditEntries`.
- `TestUserDetailAndStateFilterExpiredGrants`: expired grant not yet reaped is omitted from `GET /api/users/{id}` (`DirectResourceIDs`, `Resources`) and `GET /api/state` (`Data.Grants`).

- [ ] **Step 5: Implement admin handlers, Reconcile hook, and audit renderer**

- In `internal/admin/routes.go`:
  - Add `ExpireGrants(context.Context, time.Time) (int, error)` to `ManagementStore`.
  - In `grant`: validate optional `ExpiresAt` (`now < ExpiresAt <= now + 365*24h`), convert to UTC, upsert by `SameKey`, include `expires=<RFC3339>` in audit action when set.
  - In `revokeGrant`: delete by `SameKey`.
  - In `Reconcile`: call `a.options.DB.ExpireGrants(ctx, time.Now().UTC())` before `a.options.Publisher.PublishLatest(ctx)`.
- In `internal/admin/users.go` (`userDetail`) and `internal/admin/access.go` (`managementView`): filter out `grant.IsExpired(now)`.
- In `internal/admin/audit.go`: render `grant.expire` as `"限时授权到期自动撤销"`.

- [ ] **Step 6: Run tests with `-race` and commit**

Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/domain ./internal/policy ./internal/application ./internal/admin`
Expected: PASS.
Commit:
```bash
git add internal/domain/ internal/policy/ internal/application/ internal/admin/
git commit -m "feat(policy): add time-limited grants with automatic Reconcile expiry"
```

---

### Task 3: Policy Simulator Engine & Module-Clipped Admin API (FR-004 Backend)

**Files:**
- Create: `internal/policy/simulate.go`
- Create: `internal/policy/simulate_test.go`
- Create: `internal/admin/simulate.go`
- Create: `internal/admin/simulate_test.go`
- Modify: `internal/admin/routes.go` (register `POST /api/policy/simulate`)
- Modify: `internal/admin/access.go` (permit `POST /api/policy/simulate` for `domain.ModuleResources`)

**Interfaces:**
- Consumes: `domain.State`, `policy.UserResourcesAt`, `domain.Site.AccessPrefix`, `publish.Publisher.Status`.
- Produces:
  - `policy.SimulationRequest`, `policy.SimulationResult`, `policy.MatchedGrant`, `policy.RoutePathInfo`, `policy.DeviceCheck`
  - `policy.SimulateAccess(state domain.State, req SimulationRequest, now time.Time, isolated []netip.Addr) (SimulationResult, error)`
  - HTTP `POST /api/policy/simulate` (requires `ModuleResources`; clips `UserStatus` without `ModuleAccounts` and clips `DeviceID`/`TunnelIP`/`Isolated` when `!SuperAdmin`).

- [ ] **Step 1: Write failing unit tests in `internal/policy/simulate_test.go`**

Test cases:
- `TestSimulateAccessDepartmentInheritanceAndL4`: user inherits resource with `tcp:5432` via grandparent department -> `tcp:5432` returns `Allowed=true` with department chain; `tcp:22` returns `Allowed=false` citing L4 port rule; empty `Protocol` returns `Allowed=true, PortRestricted=true` listing `tcp:5432`.
- `TestSimulateAccessMappedNodeRealIPHint`: target matches a mapped site's real LAN IP -> returns `Allowed=false` with `Reason` pointing to the mapped VPN access IP; querying the mapped VPN access IP returns `Allowed=true` with `RoutePath.Kind == "site"` and `Mapped == true`.
- `TestSimulateAccessTunnelPoolBlocked`: target inside OpenVPN/WireGuard tunnel network (not a tunnel-mode site `/32`) returns `Allowed=false` citing client-to-client prohibition.
- `TestSimulateAccessDeviceReadinessAndIsolation`: flags WireGuard device whose `ExportedRoutes` lacks the target IP (`RoutesCovered=false`) and flags isolated tunnel IP (`Isolated=true`).
- `TestSimulateAccessIgnoresExpiredGrantsAndDisabledUser`: expired grant yields `Allowed=false`; disabled user yields `Allowed=false, AccountBlocked=true`.

- [ ] **Step 2: Run policy simulator tests to verify they fail**

Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test ./internal/policy -run TestSimulateAccess`
Expected: FAIL with undefined `SimulateAccess`.

- [ ] **Step 3: Implement `internal/policy/simulate.go`**

Implement `SimulateAccess(state, req, now, isolated)`:
- Validate `TargetIP` (valid IPv4), `Protocol` (`""`, `"tcp"`, `"udp"`, `"icmp"`), and `Port` (`1..65535` for tcp/udp, `0` for `""`/icmp).
- Evaluate user status, walk user/group/department chains (building readable department name chain), filter expired grants, evaluate site readiness & mapped real-IP hints, check L3/L4 coverage, and inspect user's non-revoked devices + `ExportedRoutes` + `isolated`.

- [ ] **Step 4: Run `internal/policy` tests with `-race`**

Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./internal/policy`
Expected: PASS.

- [ ] **Step 5: Write failing admin API tests in `internal/admin/simulate_test.go`**

Test cases:
- `TestSimulateEndpointPermissionsAndModuleClipping`:
  - `ModuleSessions`-only admin receives `403`.
  - `ModuleResources`-only admin (not `ModuleAccounts`, not `SuperAdmin`) receives `200`, gets `Allowed`, `Reason`, `MatchedGrants`, `RoutePath`, `AccountBlocked`, and anonymized device summary (`HasOpenVPN`, `HasWireGuard`, `WireGuardRoutesCovered`) with **no** `UserStatus`, `DeviceID`, `TunnelIP`, or `Isolated` leaked.
  - `SuperAdmin` receives full `UserStatus` and per-device details including `TunnelIP` and `Isolated`.
- `TestSimulateEndpointDegradesWhenGatewayUnavailable`: when `Publisher.Status` fails, returns `200` with `GatewayStatusAvailable: false` instead of 502.

- [ ] **Step 6: Implement `internal/admin/simulate.go` and register route**

- Register `a.route("POST /api/policy/simulate", a.simulatePolicy)` in `internal/admin/routes.go` and add to `ModuleResources` branch in `internal/admin/access.go`.
- Implement `a.simulatePolicy` in `internal/admin/simulate.go` with strict module clipping and gateway-unavailable graceful degradation.

- [ ] **Step 7: Run Go verification suite and commit**

Run: `GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./... && GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" vet ./...`
Expected: PASS.
Commit:
```bash
git add internal/policy/ internal/admin/
git commit -m "feat(policy): add policy reachability simulator with module-clipped API"
```

---

### Task 4: Frontend Phase 1 — WireGuard QR Code, Self-Password Change & Forced-Change Gate (FR-001 & FR-002 Frontend)

**Files:**
- Modify: `web/src/api/client.ts` (add `code?: string` to `ApiError`)
- Modify: `web/src/api/types.ts` (add `MustChangePassword?: boolean`, `Grant.ExpiresAt?: string`, `SimulationRequest`/`SimulationResult`)
- Modify: `web/src/auth/sessionContext.ts` (expose `updateCsrf: (csrf: string) => void`)
- Modify: `web/src/auth/SessionProvider.tsx` (handle `MustChangePassword` from `GET/POST /api/session` before `/api/me` and polling; render forced password change screen)
- Create: `web/src/pages/connection/ChangePasswordModal.tsx` (reusable form for both forced full-screen gate and voluntary modal)
- Create: `web/src/pages/wireguard/WireGuardQRModal.tsx` (AntD `<QRCode errorLevel="L" size={280} />`, 2,900-byte guard, copy & Blob download without extra POST, clears state on close/unmount)
- Modify: `web/src/pages/wireguard/WireGuardDownload.tsx` (add「扫码导入」button)
- Modify: `web/src/pages/connection/useConnectionActions.ts` (add `fetchWireGuardText`, `changePassword`)
- Modify: `web/src/pages/connection/PersonalPortal.tsx` (wire QR modal + local-account「修改密码」button)
- Modify: `web/src/pages/connection/AdminConnectionPage.tsx` (wire QR modal + local-account「修改密码」button)
- Modify: `web/src/pages/accounts/AccountForm.tsx` (add「下次登录强制修改密码」checkbox)

**Interfaces:**
- Consumes: Task 1 endpoints (`PUT /api/me/password`, `GET/POST /api/session` `MustChangePassword`, `POST /api/users` / `PUT /api/users/{id}/password` `MustChangePassword`), existing `POST /api/me/wireguard/profile`.
- Produces: `WireGuardQRModal`, `ChangePasswordModal`, `ForcePasswordChangeCard`, `SessionContext.updateCsrf`.

- [ ] **Step 1: Update API client, types, and `SessionProvider` forced-password-change gate**

- Add `public readonly code?: string` to `ApiError` in `web/src/api/client.ts` (parsed from `result?.Code`).
- Add `MustChangePassword?: boolean` to `User`, `ExpiresAt?: string` to `Grant`, and Policy Simulator request/response types in `web/src/api/types.ts`.
- In `web/src/auth/SessionProvider.tsx`:
  - Track `mustChangePassword` from `GET /api/session` and `POST /api/session`.
  - Only run `refresh()` (`GET /api/me`) and `usePolling` when `Boolean(csrf) && !mustChangePassword`.
  - When `csrf && mustChangePassword`, render `ForcePasswordChangeCard` (using `PUT /api/me/password`, then updating CSRF via `begin(newCSRF, false)` so `/api/me` loads cleanly).
  - Expose `updateCsrf` on `SessionContext` so voluntary password changes rotate CSRF in place.

- [ ] **Step 2: Implement `ChangePasswordModal.tsx` and wire into portals & `AccountForm.tsx`**

- Build `ChangePasswordModal` and `ForcePasswordChangeCard` with Ant Design `Form` (`CurrentPassword`, `NewPassword` min 8 chars, `ConfirmPassword` matching validation).
- Add「修改密码」button for local accounts (`!me.User.Source`) in `PersonalPortal.tsx` and `AdminConnectionPage.tsx`.
- Add `MustChangePassword` checkbox (`Checkbox`) in `AccountForm.tsx` for both creating a local account and resetting a local password.

- [ ] **Step 3: Implement `WireGuardQRModal.tsx` and wire into `WireGuardDownload.tsx` & connection pages**

- In `useConnectionActions.ts`, add `loadWireGuardConfig(): Promise<string>` calling `request('me/wireguard/profile', 'POST')`, returning `response.text()`, and triggering `reload()`.
- In `WireGuardQRModal.tsx`:
  - Render `<QRCode value={config} errorLevel="L" size={280} />` when `new TextEncoder().encode(config).length <= 2900`; otherwise show an `Alert` explaining the config has too many routes for a QR code.
  - Provide「复制配置」(`navigator.clipboard.writeText`) and「下载 .conf」(create `Blob` from `config` directly — no second POST!).
  - Clear `config` string in parent state immediately on modal close and on unmount (`useEffect` cleanup).
- Wire「扫码导入」button in `WireGuardDownload.tsx`, `PersonalPortal.tsx`, and `AdminConnectionPage.tsx`.

- [ ] **Step 4: Run frontend format, lint, and build checks and commit**

Run: `npm --prefix web run format && npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build`
Expected: 0 errors, 0 warnings.
Commit:
```bash
git add web/src/
git commit -m "feat(web): add WireGuard QR modal and local self-password change UI"
```

---

### Task 5: Frontend Phase 1 — Grant TTL UI, Policy Simulator Tab & Online Admin Guide Update (FR-003, FR-004 Frontend & Docs)

**Files:**
- Modify: `web/src/pages/resources/GrantForm.tsx` (TTL preset selector + custom datetime picker sending `ExpiresAt`)
- Modify: `web/src/pages/resources/GrantsTable.tsx` (expiry column with remaining-time / expiring-soon tag)
- Create: `web/src/pages/resources/PolicySimulator.tsx` (user selector, IPv4, optional protocol/port, verdict alert, matched grants, route path, device readiness)
- Modify: `web/src/pages/resources/ResourcesPage.tsx` (add「权限模拟」tab alongside「资源管理」and「授权关系」)
- Modify: `web/src/pages/guide/AdminGuidePage.tsx` (document WireGuard QR import, self/forced password change, Grant TTL, and Policy Simulator)

**Interfaces:**
- Consumes: Task 2 (`POST /api/grants` `ExpiresAt`, `Grant.ExpiresAt`) and Task 3 (`POST /api/policy/simulate`).
- Produces: Complete Phase 1 admin UI and synchronized admin documentation.

- [ ] **Step 1: Add Grant TTL controls to `GrantForm.tsx` and expiry column to `GrantsTable.tsx`**

- In `GrantForm.tsx`: add `Duration` radio/select (`permanent` default, `2h`, `8h`, `24h`, `7d`, `custom` with native `<Input type="datetime-local" />` or AntD `DatePicker showTime`), compute ISO-8601 UTC `ExpiresAt` on submit (omitting `ExpiresAt` for permanent).
- In `GrantsTable.tsx`: add「有效期」column displaying `永久` or formatted expiry time + warning `<Tag color="orange">` when remaining time < 24 hours.

- [ ] **Step 2: Implement `PolicySimulator.tsx` and mount as third tab in `ResourcesPage.tsx`**

- Form fields: User (`Select` from `data?.Users`), Target IPv4 (`Input`), Protocol (`Select`: 不限 / TCP / UDP / ICMP), Port (`InputNumber` 1–65535, shown when TCP/UDP selected).
- Submit calls `request('policy/simulate', 'POST', payload)` via `useSession()` and renders:
  - Verdict `<Alert type={result.Allowed ? 'success' : 'error'} />` with `Reason` (and warning tag if `PortRestricted`).
  - Matched grants list (resource name, subject type + label, department chain, expiry, L4 ports).
  - Route path card (公网网关直达 vs 接入节点名称、访问模式、映射状态、就绪状态).
  - Device readiness summary (handles both full SuperAdmin view and clipped non-SuperAdmin summary cleanly).

- [ ] **Step 3: Sync `AdminGuidePage.tsx` with Phase 1 capabilities**

Update relevant tabs (`双协议配置` -> WireGuard QR code, `资源与 L4 端口` -> Grant TTL + Policy Simulator, `账号、安全与证书` -> self-password change + forced initial change).

- [ ] **Step 4: Run full frontend + Go verification checks and commit**

Run:
```bash
npm --prefix web run format && npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build
GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" test -race ./... && GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" vet ./... && GOTOOLCHAIN=local "$HOME/go/go1.26.10/bin/go" build ./cmd/openvpn-admin ./cmd/openvpn-gateway
```
Expected: All pass with 0 errors and 0 warnings.
Commit:
```bash
git add web/src/
git commit -m "feat(web): add Grant TTL controls, policy simulator tab, and guide updates"
```

---

### Task 6: Phase 1 Independent Security & Compatibility Review + PostgreSQL Store Verification

- [ ] **Step 1: Run real PostgreSQL `internal/store` race tests**

Run `internal/store` `-race` tests against local PostgreSQL Docker container (`postgres:17-alpine`) verifying `RotateUserSession` on PostgreSQL as well as SQLite.

- [ ] **Step 2: Run independent code review of all Phase 1 commits**

Launch a fresh `research` reviewer subagent to audit the Phase 1 diff for security regressions, race conditions, module clipping leaks, and edge cases; fix any findings before starting Phase 2.
