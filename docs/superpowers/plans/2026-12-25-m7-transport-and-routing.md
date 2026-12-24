# M7 Anti-Censorship Transport & Advanced Routing Implementation Plan

**Goal:** Implement WireGuard-over-TLS 443 WSTunnel (`internal/infrastructure/runtime/wstunnel` + `openvpn-sync tunnel`), Controlled Exit Node with RFC 1918 isolation, and Controlled Site-to-Site Routing Policies, complete with Web UI and full race tests.

**Spec:** `docs/superpowers/specs/2026-12-25-m7-transport-and-routing-design.md`

---

### Task 1: Pure-Go WSTunnel Runtime + WireGuard Config Extension + `openvpn-sync tunnel`
- Extend `WireGuardConfig` / `WireGuardSettings` (`WSTunnelEnabled`, `WSTunnelPort`, `WSTunnelPath`) across domain, statedoc, repository, and `GET /api/me/gateways`.
- Implement RFC 6455 binary-frame WebSocket-over-TLS UDP bridge in `internal/infrastructure/runtime/wstunnel/{frame,server,client,wstunnel_test}.go`.
- Hook `wstunnel.Server` into `cmd/openvpn-gateway/server.go` (`firewall.ApplyWSTunnel`).
- Add `cmd/openvpn-sync/tunnel.go` + `tunnel_test.go`.

### Task 2: Controlled Exit Node & Controlled Site-to-Site Routing Policy
- Add `ExitNodeConfig` and `SiteRoute` models to `statedoc`, `domain/network`, `domain/access`.
- Compile `DevicePolicy.AllowExitNode` and `PolicySnapshot.SiteRoutes` in `internal/domain/access/service/compiler.go`.
- Render RFC 1918/ULA-isolated Exit Node rules and explicit Site-to-Site L3/L4 `site_forward` rules in `internal/infrastructure/runtime/firewall/{policy,nftables}.go`.
- Add application services, repositories, HTTP handlers (`GET/PUT /api/exit-node/config`, `GET/POST/PUT/DELETE /api/site-routes`), RBAC, and DI (`make wire`).
- Add unit tests for nftables, compiler, and API flows.

### Task 3: M7 Web UI (`WireGuardSettings`, `ExitNodeTab`, `SiteRoutesPanel`) & Verification
- Update `web/src/api/types.ts`, `WireGuardSettings.tsx`, create `web/src/pages/security/ExitNodeTab.tsx` and `web/src/pages/accessNodes/SiteRoutesPanel.tsx`, mount in `SecurityPage.tsx` and `AccessNodesPage.tsx`.
- Run `npm --prefix web run format:check && lint && build`, `go test -race ./...`, `go vet ./...`, and cross-platform builds.
