# M8 Clientless ZTNA & Native IPsec/IKEv2 Implementation Plan

**Goal:** Deliver browser-based Clientless ZTNA HTTP/WebSocket reverse proxy (`/ztna/<app-id>/...`) reusing all existing RBAC/grants/conditions/Step-Up controls, plus Native IPsec/IKEv2 (`xfrm` + strongSwan `swanctl` + Apple `.mobileconfig` & Windows `.ps1` export) with Web UI and full verification.

**Spec:** `docs/superpowers/specs/2026-12-25-m8-ztna-and-ipsec-design.md`

---

### Task 1: Clientless ZTNA Reverse Proxy (`/ztna/<app-id>/...`)
- Add `ZTNAApp` model to `internal/domain/access/model/ztna.go` & `statedoc/state.go`.
- Add CRUD repository methods and `internal/application/access/service/ztna.go` (`ZTNAService`: CRUD, authorized user apps, per-request authorization + Step-Up + SSRF guard).
- Add `internal/interfaces/http/handler/access/ztna.go` (`ZTNAHandler`: admin CRUD `/api/ztna/apps`, personal list `/api/me/ztna/apps`, and HTTP/WebSocket reverse proxy `/ztna/{id}` & `/ztna/{id}/{rest...}` stripping session cookies & rewriting root redirects).
- Wire DI (`make wire`), router, RBAC, and unit tests (`ztna_test.go`).

### Task 2: Native IPsec/IKEv2 Runtime (`xfrm` + `swanctl`) & Profile Export (`.mobileconfig` / `.ps1`)
- Add `ProtocolIPsec` and `IPsecConfig` / `IPsecPolicy` across domain, statedoc, persistence, snapshot converters, and `firewall` (`xfrm-vpn` interface in `nftables.go`).
- Implement `internal/infrastructure/runtime/ipsec/{runtime,profiles,ipsec_test}.go` (ECDSA P-256 IKEv2 CA/certs, `swanctl.conf` rendering, XFRM link/route management, Apple `.mobileconfig` & Windows `.ps1` export).
- Hook into `cmd/openvpn-gateway/server.go`, add `IPsecService` & `IPsecHandler` (`GET/PUT /api/ipsec`, `POST /api/me/ipsec/profile`), wire DI (`make wire`), router, RBAC, and tests.

### Task 3: M8 Web UI (`ZTNAAppsPanel`, `IPsecSettings`, `PersonalPortal` launch & download cards) + Docs & Final Verification
- Update `web/src/api/types.ts`, create `ZTNAAppsPanel.tsx` & `IPsecSettings.tsx`, mount in `ResourcesPage.tsx`, `OpenVPNPage.tsx`, `PersonalPortal.tsx`.
- Update `README.md`, `deploy/docker/README.md`, and `docs/operations/deployment.md` with M6–M8 features.
- Run full `npm --prefix web run format:check && lint && build`, `go test -race ./...`, `go vet ./...`, and cross-platform builds.
