package network

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/revtunnel"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wstunnel"
	nethandler "github.com/goairix/openvpn/internal/interfaces/http/handler/network"
)

// RevTunnelHubAdapter adapts *revtunnel.Hub to application ConnectorHubPort and HTTP WebSocketUpgrader.
type RevTunnelHubAdapter struct {
	Hub *revtunnel.Hub
}

var (
	_ netapp.ConnectorHubPort      = (*RevTunnelHubAdapter)(nil)
	_ nethandler.WebSocketUpgrader = (*RevTunnelHubAdapter)(nil)
)

// NewRevTunnelHubAdapter wraps hub in a port adapter.
func NewRevTunnelHubAdapter(hub *revtunnel.Hub) *RevTunnelHubAdapter {
	return &RevTunnelHubAdapter{Hub: hub}
}

func (a *RevTunnelHubAdapter) SyncTargets(connectorID string, targets []netapp.ConnectorTargetSpec) error {
	specs := toRevTunnelSpecs(targets)
	return a.Hub.SyncTargets(connectorID, specs)
}

func (a *RevTunnelHubAdapter) Dial(ctx context.Context, connectorID, serviceID, protocol string) (net.Conn, error) {
	return a.Hub.Dial(ctx, connectorID, serviceID, protocol)
}

func (a *RevTunnelHubAdapter) Disconnect(connectorID string) {
	a.Hub.Disconnect(connectorID)
}

func (a *RevTunnelHubAdapter) Status(connectorID string) (netapp.ConnectorLiveStatus, bool) {
	st, ok := a.Hub.Status(connectorID)
	if !ok {
		return netapp.ConnectorLiveStatus{}, false
	}
	return netapp.ConnectorLiveStatus{
		Online:        st.Online,
		RemoteIP:      st.RemoteIP,
		Version:       st.Version,
		RTTMs:         st.RTTMs,
		ActiveStreams: st.ActiveStreams,
		LastSeenAt:    st.LastSeenAt,
	}, true
}

func (a *RevTunnelHubAdapter) AllStatuses() map[string]netapp.ConnectorLiveStatus {
	raw := a.Hub.AllStatuses()
	out := make(map[string]netapp.ConnectorLiveStatus, len(raw))
	for id, st := range raw {
		out[id] = netapp.ConnectorLiveStatus{
			Online:        st.Online,
			RemoteIP:      st.RemoteIP,
			Version:       st.Version,
			RTTMs:         st.RTTMs,
			ActiveStreams: st.ActiveStreams,
			LastSeenAt:    st.LastSeenAt,
		}
	}
	return out
}

func (a *RevTunnelHubAdapter) HandleConnectorUpgrade(
	w http.ResponseWriter,
	r *http.Request,
	connectorID, remoteIP, version string,
	targets []netapp.ConnectorTargetSpec,
) error {
	conn, br, err := revtunnel.UpgradeServer(w, r)
	if err != nil {
		return err
	}
	sess, err := a.Hub.RegisterConn(connectorID, conn, br, revtunnel.ConnectorMeta{
		RemoteIP: remoteIP,
		Version:  version,
	}, toRevTunnelSpecs(targets))
	if err != nil {
		_ = conn.Close()
		return err
	}
	<-sess.Done()
	return nil
}

// BridgeForwardStream upgrades a personal L4 forward WebSocket request and bridges binary frames
// full-duplex with the dialed connector upstream stream.
func (a *RevTunnelHubAdapter) BridgeForwardStream(
	w http.ResponseWriter,
	r *http.Request,
	dialUpstream func(ctx context.Context) (net.Conn, error),
) (bytesIn, bytesOut int64, err error) {
	upstream, err := dialUpstream(r.Context())
	if err != nil {
		http.Error(w, "connector upstream unavailable", http.StatusBadGateway)
		return 0, 0, err
	}
	wsConn, br, err := revtunnel.UpgradeServer(w, r)
	if err != nil {
		_ = upstream.Close()
		return 0, 0, err
	}
	defer wsConn.Close()
	defer upstream.Close()

	stop := context.AfterFunc(r.Context(), func() {
		_ = wsConn.Close()
		_ = upstream.Close()
	})
	defer stop()

	var inCount, outCount atomic.Int64
	var wsWriteMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)

	// Upstream -> client WebSocket binary frames (unmasked server-to-client).
	go func() {
		defer wg.Done()
		buf := make([]byte, revtunnel.MaxChunkBytes)
		for {
			n, rerr := upstream.Read(buf)
			if n > 0 {
				outCount.Add(int64(n))
				wsWriteMu.Lock()
				werr := wstunnel.WriteFrame(wsConn, 0x2, buf[:n], false)
				wsWriteMu.Unlock()
				if werr != nil {
					_ = wsConn.Close()
					_ = upstream.Close()
					return
				}
			}
			if rerr != nil {
				wsWriteMu.Lock()
				_ = wstunnel.WriteFrame(wsConn, 0x8, nil, false)
				wsWriteMu.Unlock()
				return
			}
		}
	}()

	// Client WebSocket binary frames (masked client-to-server) -> upstream.
	go func() {
		defer wg.Done()
		for {
			op, payload, rerr := wstunnel.ReadFrame(br, true)
			if rerr != nil {
				_ = upstream.Close()
				_ = wsConn.Close()
				return
			}
			switch op {
			case 0x8: // close
				if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				} else {
					_ = upstream.Close()
				}
				return
			case 0x9: // ping
				wsWriteMu.Lock()
				_ = wstunnel.WriteFrame(wsConn, 0xA, payload, false)
				wsWriteMu.Unlock()
			case 0x2: // binary
				if len(payload) > 0 {
					inCount.Add(int64(len(payload)))
					if _, werr := upstream.Write(payload); werr != nil {
						_ = upstream.Close()
						_ = wsConn.Close()
						return
					}
				}
			}
		}
	}()

	wg.Wait()
	return inCount.Load(), outCount.Load(), nil
}

func toRevTunnelSpecs(in []netapp.ConnectorTargetSpec) []revtunnel.TargetSpec {
	out := make([]revtunnel.TargetSpec, len(in))
	for i, t := range in {
		out[i] = revtunnel.TargetSpec{
			ServiceID:  t.ServiceID,
			Protocol:   t.Protocol,
			TargetAddr: t.TargetAddr,
		}
	}
	return out
}

// ZTNAResourceAccessAdapter adapts ZTNAService to netapp.ResourceAccessPort.
type ZTNAResourceAccessAdapter struct {
	ZTNA *accessapp.ZTNAService
}

var _ netapp.ResourceAccessPort = (*ZTNAResourceAccessAdapter)(nil)

func (a *ZTNAResourceAccessAdapter) CheckResourceAccess(ctx context.Context, userID, resourceID, sourceIP string) (netapp.ResourceAccessDecision, error) {
	if a.ZTNA == nil {
		return netapp.ResourceAccessDecision{Allowed: false, Reason: "零信任引擎未初始化"}, nil
	}
	var src netip.Addr
	if ip, err := netip.ParseAddr(strings.TrimSpace(sourceIP)); err == nil {
		src = ip.Unmap()
	}
	res, err := a.ZTNA.CheckResourceAccess(ctx, userID, resourceID, src)
	if err != nil {
		return netapp.ResourceAccessDecision{}, err
	}
	return netapp.ResourceAccessDecision{
		Allowed:        res.Allowed,
		Reason:         res.Reason,
		ResourceName:   res.ResourceName,
		StepUpRequired: res.StepUpRequired,
		StepUpActive:   res.StepUpActive,
	}, nil
}
