# M6 Next-Gen Core Network Enhancements Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver WireGuard per-peer PQ-PSK with rotation, resource-level ICMPv4/v6 policy rules, gateway-embedded permission-aware private DNS proxy with SQLite/PostgreSQL DNS audit logs, and `openvpn-sync probe` multi-gateway latency/MTU probing.

**Architecture:** Extend domain value objects/models (`WireGuardConfig`, `ResourceMeta`, `DevicePolicy`, `DNSProxyConfig`, `DNSQueryLog`), preserve legacy snapshot digests via `omitempty`/`omitzero`, implement pure-Go RFC 1035 DNS proxy and WireGuard PSK key files on the gateway, add migration `009_dns_proxy_and_network.sql` for SQLite & PostgreSQL, expose minimal RBAC-guarded HTTP routes & Web UI tabs, and extend `cmd/openvpn-sync`.

**Tech Stack:** Go 1.26 stdlib, SQLite, PostgreSQL, Linux nftables / WireGuard, React 19 + TypeScript + Ant Design 6.

**Spec:** `docs/superpowers/specs/2026-12-25-m6-nextgen-network-design.md`

## Global Constraints

- Pure Go 1.26 stdlib + existing `go.mod` dependencies; zero new Go/npm packages.
- Strict 4-layer DDD (`internal/arch_test.go` must pass); run `make wire` on DI edits.
- Work directly on local `main`; no git worktrees; never `git push` without explicit user authorization.
- Preserve `TestLegacySnapshotDigest` byte-for-byte when M6 features are disabled.
- All new SQL tables require matching SQLite and PostgreSQL migrations verified against real PostgreSQL 17 Docker.

## Review Focus

- Legacy snapshots with `EnablePSK=false`, `AllowICMP=false`, `DNSProxy=nil` must produce the exact previous canonical JSON & SHA-256 digest.
- Malformed/truncated UDP DNS packets (including pointer compression loops) sent to the gateway DNS proxy must never panic or allocate unbounded memory.
- ICMP rules must only allow `echo-request` outbound and `echo-reply` inbound for explicitly authorized `AllowICMP` destinations, never blanket ICMP.
- Rotating a WireGuard PSK must invalidate the old PSK atomically in `wg syncconf` and never leak the plaintext PSK into logs, DB, or audit trails.
- `GET /api/me/gateways` must never leak internal Unix socket paths, private mTLS endpoints, or disabled gateways.

---

### Task 1: WireGuard Per-Peer PQ-PSK & Resource-Level ICMPv4/v6 Policy

**Files:**
- Modify: `internal/domain/network/model/wireguard.go`, `internal/domain/access/model/grant.go`, `internal/domain/access/model/snapshot.go`, `internal/domain/access/model/governance.go`
- Modify: `internal/domain/access/service/compiler.go`, `internal/domain/access/service/simulator.go`
- Modify: `internal/infrastructure/persistence/statedoc/wireguard.go`, `internal/infrastructure/persistence/statedoc/state.go`
- Modify: `internal/infrastructure/persistence/policy/policy.go`, `internal/infrastructure/persistence/repository/gateway/snapshot.go`, `internal/infrastructure/persistence/repository/network/network.go`, `internal/infrastructure/persistence/repository/access/grant.go`
- Modify: `internal/infrastructure/runtime/wireguard/runtime.go`, `internal/infrastructure/runtime/wireguard/profile.go`, `internal/infrastructure/runtime/wireguard/mapped_nodes.go`
- Modify: `internal/infrastructure/runtime/firewall/nftables.go`, `internal/infrastructure/runtime/firewall/server.go`, `internal/infrastructure/runtime/firewall/client.go`
- Modify: `internal/interfaces/http/handler/access/resource.go`, `internal/interfaces/http/handler/network/network.go`, `internal/interfaces/http/router/router.go`, `internal/interfaces/http/middleware/rbac.go`
- Test: `internal/infrastructure/runtime/firewall/icmp_test.go`, `internal/infrastructure/runtime/wireguard/psk_test.go`, `internal/domain/access/service/icmp_test.go`

- [ ] **Step 1: Add `EnablePSK` & `PSKGeneration` to WireGuard config/peer models and `AllowICMP` / `ICMPDestinations` to Resource/DevicePolicy models**
- [ ] **Step 2: Compile `ICMPDestinations` in `BuildSnapshot`, support `icmp`/`icmpv6` in `SimulateAccess`, and render `echo-request`/`echo-reply` rules in `nftables.go`**
- [ ] **Step 3: Implement gateway-local 32-byte per-peer PSK storage, rotation endpoint (`POST /wireguard/psk/rotate`), `wg syncconf` & `.conf` rendering, and control-plane `POST /api/wireguard/psk/rotate`**
- [ ] **Step 4: Write unit tests for ICMP nftables/simulator and WireGuard PSK generation/rotation/profile rendering, run `go test -race`, and commit**

---

### Task 2: Gateway Embedded Private DNS Proxy + Migration 009 + DNS Audit Logs

**Files:**
- Create: `internal/infrastructure/persistence/store/migrations/009_dns_proxy_and_network.sql`
- Create: `internal/infrastructure/persistence/store/migrations/postgres/009_dns_proxy_and_network.sql`
- Create: `internal/infrastructure/persistence/store/dns_logs.go`
- Create: `internal/domain/observability/model/dns_log.go`, `internal/domain/observability/repository/dns_log.go`
- Create: `internal/infrastructure/runtime/dnsproxy/wire.go`, `internal/infrastructure/runtime/dnsproxy/server.go`, `internal/infrastructure/runtime/dnsproxy/server_test.go`
- Create: `internal/application/observability/service/dns_proxy.go`, `internal/interfaces/http/handler/observability/dns_proxy.go`
- Modify: `internal/infrastructure/runtime/firewall/nftables.go` (allow tunnel `:53` to gateway tunnel IP only when `DNSProxyEnabled`), `internal/infrastructure/runtime/firewall/server.go`
- Modify: `internal/di/`, `internal/interfaces/http/router/router.go`, `internal/interfaces/http/middleware/rbac.go`

- [ ] **Step 1: Add SQLite + PostgreSQL migration `009_dns_proxy_and_network.sql` (`dns_query_logs`) and store CRUD**
- [ ] **Step 2: Build pure-Go RFC 1035 wire parser/builder and bounded permission-aware DNS proxy server (`dnsproxy`) with unit tests covering malformed packets, compression loops, unauthorized `NXDOMAIN`, and upstream forwarding**
- [ ] **Step 3: Wire DNS proxy config (`GET/PUT /api/dns-proxy/config`), DNS log query (`GET /api/dns-logs`), nftables `:53` input/output rule when enabled, and DI (`make wire`)**
- [ ] **Step 4: Run `go test -race` across affected packages and commit**

---

### Task 3: `openvpn-sync probe` Multi-Gateway Latency/MTU Probing & `GET /api/me/gateways`

**Files:**
- Create: `cmd/openvpn-sync/probe.go`, `cmd/openvpn-sync/probe_test.go`
- Modify: `cmd/openvpn-sync/main.go`, `cmd/openvpn-sync/client.go`
- Modify: `internal/interfaces/http/handler/gateway/cluster.go`, `internal/interfaces/http/router/router.go`, `internal/interfaces/http/middleware/rbac.go`

- [ ] **Step 1: Add read-only `GET /api/me/gateways` exposing only enabled gateways' public name/region/host/ports**
- [ ] **Step 2: Implement `openvpn-sync probe` concurrent RTT/reachability/MTU probe with human & `-json` output**
- [ ] **Step 3: Write unit tests for `probe` and `/api/me/gateways`, run `go test -race`, and commit**

---

### Task 4: Frontend UI for M6 (WireGuard PSK, Resource `AllowICMP`, DNS Proxy & Logs)

**Files:**
- Modify: `web/src/api/types.ts`
- Modify: `web/src/pages/wireguard/WireGuardSettings.tsx` (PQ-PSK toggle + one-click rotate)
- Modify: `web/src/pages/resources/ResourceForm.tsx`, `web/src/pages/resources/PolicySimulator.tsx` (`AllowICMP` switch + `icmp`/`icmpv6` simulation)
- Create: `web/src/pages/sessions/DNSLogsPanel.tsx`, `web/src/pages/security/DNSProxyTab.tsx`
- Modify: `web/src/pages/sessions/SessionsPage.tsx`, `web/src/pages/security/SecurityPage.tsx`, `web/src/pages/guide/AdminGuidePage.tsx`

- [ ] **Step 1: Implement all M6 UI controls and tabs**
- [ ] **Step 2: Run `npm --prefix web run format:check && npm --prefix web run lint && npm --prefix web run build` and commit**

---

### Task 5: PostgreSQL 17 Docker Migration 009 Contract Test, Full Regression & Closeout

**Files:**
- Modify: `internal/infrastructure/persistence/store/governance_migrations_test.go`
- Modify: `docs/superpowers/specs/2026-12-25-m6-nextgen-network-design.md`

- [ ] **Step 1: Add `009_dns_proxy_and_network.sql` (`dns_query_logs`) assertions to PostgreSQL contract test and run against real `postgres:17-alpine` Docker container**
- [ ] **Step 2: Run `gofmt`, `go vet ./...`, `go test -race ./...`, cross-platform builds, and commit M6 closeout**
