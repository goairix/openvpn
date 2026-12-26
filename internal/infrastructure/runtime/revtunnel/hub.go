package revtunnel

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sync"
	"time"
)

// ConnectorMeta carries metadata observed when an edge connector establishes its outbound tunnel.
type ConnectorMeta struct {
	RemoteIP string
	Version  string
}

// ConnectorRuntimeStatus reports live hub telemetry for one registered edge connector.
type ConnectorRuntimeStatus struct {
	ConnectorID   string    `json:"ConnectorID"`
	Online        bool      `json:"Online"`
	RemoteIP      string    `json:"RemoteIP,omitempty"`
	Version       string    `json:"Version,omitempty"`
	RTTMs         int64     `json:"RTTMs"`
	ActiveStreams int       `json:"ActiveStreams"`
	ConnectedAt   time.Time `json:"ConnectedAt,omitempty"`
	LastSeenAt    time.Time `json:"LastSeenAt,omitempty"`
}

type hubEntry struct {
	session     *MuxSession
	meta        ConnectorMeta
	connectedAt time.Time
}

// Hub tracks all live outbound EdgeConnector WebSocket sessions and dials streams through them.
type Hub struct {
	mu      sync.RWMutex
	entries map[string]*hubEntry
}

// NewHub constructs a Hub.
func NewHub() *Hub {
	return &Hub{entries: make(map[string]*hubEntry)}
}

// RegisterConn binds a newly upgraded WebSocket connection to connectorID, replacing any stale session.
func (h *Hub) RegisterConn(
	connectorID string,
	conn net.Conn,
	br *bufio.Reader,
	meta ConnectorMeta,
	targets []TargetSpec,
) (*MuxSession, error) {
	sess := NewMuxSession(conn, br, MuxOptions{
		IsClient:   false,
		MaxStreams: DefaultMaxStreams,
	})
	entry := &hubEntry{
		session:     sess,
		meta:        meta,
		connectedAt: time.Now().UTC(),
	}

	h.mu.Lock()
	prev := h.entries[connectorID]
	h.entries[connectorID] = entry
	h.mu.Unlock()

	if prev != nil && prev.session != nil {
		_ = prev.session.Close()
	}

	if err := sess.SendConfigSync(targets); err != nil {
		h.mu.Lock()
		if cur, ok := h.entries[connectorID]; ok && cur.session == sess {
			delete(h.entries, connectorID)
		}
		h.mu.Unlock()
		_ = sess.Close()
		return nil, err
	}

	go func() {
		<-sess.Done()
		h.mu.Lock()
		if cur, ok := h.entries[connectorID]; ok && cur.session == sess {
			delete(h.entries, connectorID)
		}
		h.mu.Unlock()
	}()
	return sess, nil
}

// SyncTargets pushes an updated local target allowlist to an online connector.
func (h *Hub) SyncTargets(connectorID string, targets []TargetSpec) error {
	h.mu.RLock()
	entry := h.entries[connectorID]
	h.mu.RUnlock()
	if entry == nil || entry.session == nil {
		return nil
	}
	return entry.session.SendConfigSync(targets)
}

// Dial opens a logical stream through the online connector to serviceID.
func (h *Hub) Dial(ctx context.Context, connectorID, serviceID, protocol string) (net.Conn, error) {
	h.mu.RLock()
	entry := h.entries[connectorID]
	h.mu.RUnlock()
	if entry == nil || entry.session == nil {
		return nil, fmt.Errorf("revtunnel: connector %q is offline", connectorID)
	}
	return entry.session.OpenStream(ctx, serviceID, protocol)
}

// Disconnect forcefully terminates an online connector session (e.g. on token rotation or deletion).
func (h *Hub) Disconnect(connectorID string) {
	h.mu.Lock()
	entry := h.entries[connectorID]
	delete(h.entries, connectorID)
	h.mu.Unlock()
	if entry != nil && entry.session != nil {
		_ = entry.session.Close()
	}
}

// Status returns live telemetry for connectorID if currently connected.
func (h *Hub) Status(connectorID string) (ConnectorRuntimeStatus, bool) {
	h.mu.RLock()
	entry := h.entries[connectorID]
	h.mu.RUnlock()
	if entry == nil || entry.session == nil {
		return ConnectorRuntimeStatus{ConnectorID: connectorID, Online: false}, false
	}
	return ConnectorRuntimeStatus{
		ConnectorID:   connectorID,
		Online:        true,
		RemoteIP:      entry.meta.RemoteIP,
		Version:       entry.meta.Version,
		RTTMs:         entry.session.LastRTTMs(),
		ActiveStreams: entry.session.ActiveStreams(),
		ConnectedAt:   entry.connectedAt,
		LastSeenAt:    entry.session.LastSeen(),
	}, true
}

// AllStatuses snapshots runtime telemetry for all currently online connectors.
func (h *Hub) AllStatuses() map[string]ConnectorRuntimeStatus {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]ConnectorRuntimeStatus, len(h.entries))
	for id, entry := range h.entries {
		if entry == nil || entry.session == nil {
			continue
		}
		out[id] = ConnectorRuntimeStatus{
			ConnectorID:   id,
			Online:        true,
			RemoteIP:      entry.meta.RemoteIP,
			Version:       entry.meta.Version,
			RTTMs:         entry.session.LastRTTMs(),
			ActiveStreams: entry.session.ActiveStreams(),
			ConnectedAt:   entry.connectedAt,
			LastSeenAt:    entry.session.LastSeen(),
		}
	}
	return out
}
