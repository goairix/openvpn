package revtunnel

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/runtime/wstunnel"
)

const (
	DefaultMaxStreams      = 256
	maxStreamBufferBytes   = 4 * 1024 * 1024 // 4 MiB per-stream receive cap to avoid HOL blocking
	defaultOpenStreamWait  = 10 * time.Second
	defaultPingInterval    = 15 * time.Second
	defaultHeartbeatExpiry = 45 * time.Second
	defaultWriteTimeout    = 15 * time.Second
)

var (
	ErrSessionClosed  = errors.New("revtunnel: session closed")
	ErrTooManyStreams = errors.New("revtunnel: max concurrent streams exceeded")
	ErrStreamRejected = errors.New("revtunnel: stream open rejected by peer")
)

// IncomingStreamHandler handles inbound StreamOpen requests on the agent side.
type IncomingStreamHandler func(stream *Stream, serviceID, protocol string) error

// ConfigSyncHandler handles inbound ConfigSync target allowlists on the agent side.
type ConfigSyncHandler func(targets []TargetSpec)

// MuxOptions customizes MuxSession limits and callbacks.
type MuxOptions struct {
	IsClient         bool
	MaxStreams       int
	PingInterval     time.Duration
	HeartbeatTimeout time.Duration
	OnIncomingStream IncomingStreamHandler
	OnConfigSync     ConfigSyncHandler
}

// MuxSession multiplexes logical TCP/UDP streams over one WebSocket connection.
type MuxSession struct {
	conn      net.Conn
	br        *bufio.Reader
	opts      MuxOptions
	writeMu   sync.Mutex
	nextID    atomic.Uint32
	done      chan struct{}
	closeOnce sync.Once

	mu          sync.Mutex
	streams     map[uint32]*Stream
	pendingOpen map[uint32]chan streamOpenAckPayload
	closed      bool

	lastSeenNano atomic.Int64
	lastRTTMs    atomic.Int64
}

// NewMuxSession starts a multiplexed session over conn and spawns its reader/heartbeat loops.
func NewMuxSession(conn net.Conn, br *bufio.Reader, opts MuxOptions) *MuxSession {
	if br == nil {
		br = bufio.NewReaderSize(conn, 64*1024)
	}
	if opts.MaxStreams <= 0 {
		opts.MaxStreams = DefaultMaxStreams
	}
	if opts.PingInterval <= 0 {
		opts.PingInterval = defaultPingInterval
	}
	if opts.HeartbeatTimeout <= 0 {
		opts.HeartbeatTimeout = defaultHeartbeatExpiry
	}
	s := &MuxSession{
		conn:        conn,
		br:          br,
		opts:        opts,
		done:        make(chan struct{}),
		streams:     make(map[uint32]*Stream),
		pendingOpen: make(map[uint32]chan streamOpenAckPayload),
	}
	s.lastSeenNano.Store(time.Now().UnixNano())
	go s.readLoop()
	go s.heartbeatLoop()
	return s
}

// Done returns a channel closed when the session terminates.
func (s *MuxSession) Done() <-chan struct{} { return s.done }

// ActiveStreams returns the current number of open multiplexed streams.
func (s *MuxSession) ActiveStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streams)
}

// LastRTTMs returns the most recent measured ping/pong round-trip latency in milliseconds.
func (s *MuxSession) LastRTTMs() int64 { return s.lastRTTMs.Load() }

// LastSeen returns the timestamp of the last frame received from the peer.
func (s *MuxSession) LastSeen() time.Time { return time.Unix(0, s.lastSeenNano.Load()).UTC() }

// Close terminates the underlying WebSocket connection and all active streams.
func (s *MuxSession) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		streams := make([]*Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint32]*Stream)
		for id, ch := range s.pendingOpen {
			select {
			case ch <- streamOpenAckPayload{OK: false, Error: "session closed"}:
			default:
			}
			delete(s.pendingOpen, id)
		}
		s.mu.Unlock()

		for _, st := range streams {
			st.forceClose()
		}
		err = s.conn.Close()
		close(s.done)
	})
	return err
}

func (s *MuxSession) sendFrame(f Frame) error {
	return s.sendFrameDeadline(f, time.Time{})
}

func (s *MuxSession) sendFrameDeadline(f Frame, dl time.Time) error {
	raw, err := encodeFrame(f)
	if err != nil {
		return err
	}
	if !dl.IsZero() && !time.Now().Before(dl) {
		return timeoutError{}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	writeDL := time.Now().Add(defaultWriteTimeout)
	if !dl.IsZero() && dl.Before(writeDL) {
		writeDL = dl
	}
	_ = s.conn.SetWriteDeadline(writeDL)
	err = wstunnel.WriteFrame(s.conn, wsOpcodeBinary, raw, s.opts.IsClient)
	_ = s.conn.SetWriteDeadline(time.Time{})
	return err
}

// SendConfigSync pushes the authorized TargetSpec allowlist to the connected agent.
func (s *MuxSession) SendConfigSync(targets []TargetSpec) error {
	payload, err := json.Marshal(targets)
	if err != nil {
		return err
	}
	return s.sendFrame(Frame{Type: FrameConfigSync, Payload: payload})
}

// OpenStream opens a new multiplexed stream to the peer for serviceID/protocol and waits for ack.
func (s *MuxSession) OpenStream(ctx context.Context, serviceID, protocol string) (*Stream, error) {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultOpenStreamWait)
		defer cancel()
	}

	id := s.nextID.Add(1)
	if id == 0 {
		id = s.nextID.Add(1)
	}
	ackCh := make(chan streamOpenAckPayload, 1)
	st := newStream(s, id)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrSessionClosed
	}
	if len(s.streams) >= s.opts.MaxStreams {
		s.mu.Unlock()
		return nil, ErrTooManyStreams
	}
	s.streams[id] = st
	s.pendingOpen[id] = ackCh
	s.mu.Unlock()

	openPayload, err := json.Marshal(streamOpenPayload{ServiceID: serviceID, Protocol: protocol})
	if err != nil {
		s.removeStream(id)
		return nil, err
	}
	if err := s.sendFrame(Frame{Type: FrameStreamOpen, StreamID: id, Payload: openPayload}); err != nil {
		s.removeStream(id)
		return nil, err
	}

	select {
	case ack := <-ackCh:
		if !ack.OK {
			s.removeStream(id)
			st.forceClose()
			if ack.Error != "" {
				return nil, fmt.Errorf("%w: %s", ErrStreamRejected, ack.Error)
			}
			return nil, ErrStreamRejected
		}
		return st, nil
	case <-ctx.Done():
		s.removeStream(id)
		st.forceClose()
		_ = s.sendFrame(Frame{Type: FrameStreamClose, Flags: FlagRST, StreamID: id})
		return nil, ctx.Err()
	case <-s.done:
		s.removeStream(id)
		st.forceClose()
		return nil, ErrSessionClosed
	}
}

func (s *MuxSession) removeStream(id uint32) {
	s.mu.Lock()
	delete(s.streams, id)
	delete(s.pendingOpen, id)
	s.mu.Unlock()
}

func (s *MuxSession) readLoop() {
	defer func() { _ = s.Close() }()
	requireMask := !s.opts.IsClient
	for {
		opcode, wsPayload, err := wstunnel.ReadFrame(s.br, requireMask)
		if err != nil {
			return
		}
		s.lastSeenNano.Store(time.Now().UnixNano())
		switch opcode {
		case wsOpcodeClose:
			return
		case wsOpcodePing:
			s.writeMu.Lock()
			_ = wstunnel.WriteFrame(s.conn, wsOpcodePong, wsPayload, s.opts.IsClient)
			s.writeMu.Unlock()
			continue
		case wsOpcodePong:
			continue
		case wsOpcodeBinary:
		default:
			continue
		}
		f, err := decodeFrame(wsPayload)
		if err != nil {
			return
		}
		s.dispatch(f)
	}
}

func (s *MuxSession) dispatch(f Frame) {
	switch f.Type {
	case FramePing:
		_ = s.sendFrame(Frame{Type: FramePong, Payload: f.Payload})
	case FramePong:
		if len(f.Payload) == 8 {
			sent := int64(binary.BigEndian.Uint64(f.Payload))
			rtt := time.Since(time.Unix(0, sent)).Milliseconds()
			if rtt < 0 {
				rtt = 0
			}
			s.lastRTTMs.Store(rtt)
		}
	case FrameConfigSync:
		if s.opts.OnConfigSync != nil {
			var specs []TargetSpec
			if err := json.Unmarshal(f.Payload, &specs); err == nil {
				s.opts.OnConfigSync(specs)
			}
		}
	case FrameStreamOpen:
		s.handleIncomingOpen(f)
	case FrameStreamOpenAck:
		var ack streamOpenAckPayload
		if err := json.Unmarshal(f.Payload, &ack); err != nil {
			ack = streamOpenAckPayload{OK: false, Error: "invalid ack payload"}
		}
		s.mu.Lock()
		ch, ok := s.pendingOpen[f.StreamID]
		delete(s.pendingOpen, f.StreamID)
		s.mu.Unlock()
		if ok {
			select {
			case ch <- ack:
			default:
			}
		}
	case FrameStreamData:
		s.mu.Lock()
		st := s.streams[f.StreamID]
		s.mu.Unlock()
		if st != nil {
			if !st.pushData(f.Payload) {
				// Per-stream receive buffer exceeded: reset only this stalled stream
				// so one slow consumer cannot stall the entire MuxSession.
				s.removeStream(f.StreamID)
				st.forceClose()
				go func(id uint32) {
					_ = s.sendFrame(Frame{Type: FrameStreamClose, Flags: FlagRST, StreamID: id})
				}(f.StreamID)
			}
		}
	case FrameStreamClose:
		s.mu.Lock()
		st := s.streams[f.StreamID]
		s.mu.Unlock()
		if st != nil {
			if f.Flags&FlagRST != 0 {
				st.forceClose()
				s.removeStream(f.StreamID)
			} else {
				st.markRemoteEOF()
			}
		}
	}
}

func (s *MuxSession) handleIncomingOpen(f Frame) {
	var req streamOpenPayload
	if err := json.Unmarshal(f.Payload, &req); err != nil {
		s.sendOpenAck(f.StreamID, false, "invalid stream open request")
		return
	}
	if s.opts.OnIncomingStream == nil {
		s.sendOpenAck(f.StreamID, false, "inbound streams disabled")
		return
	}
	if f.StreamID == 0 {
		s.sendOpenAck(f.StreamID, false, "invalid stream id")
		return
	}
	st := newStream(s, f.StreamID)
	s.mu.Lock()
	if s.closed || len(s.streams) >= s.opts.MaxStreams {
		s.mu.Unlock()
		s.sendOpenAck(f.StreamID, false, "stream capacity exceeded")
		return
	}
	if _, exists := s.streams[f.StreamID]; exists {
		s.mu.Unlock()
		s.sendOpenAck(f.StreamID, false, "duplicate stream id")
		return
	}
	s.streams[f.StreamID] = st
	s.mu.Unlock()

	go func() {
		if err := s.opts.OnIncomingStream(st, req.ServiceID, req.Protocol); err != nil {
			s.removeStream(f.StreamID)
			st.forceClose()
			s.sendOpenAck(f.StreamID, false, err.Error())
		}
	}()
}

func (s *MuxSession) sendOpenAck(streamID uint32, ok bool, errMsg string) {
	payload, _ := json.Marshal(streamOpenAckPayload{OK: ok, Error: errMsg})
	_ = s.sendFrame(Frame{Type: FrameStreamOpenAck, StreamID: streamID, Payload: payload})
}

func (s *MuxSession) heartbeatLoop() {
	ticker := time.NewTicker(s.opts.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-ticker.C:
			last := time.Unix(0, s.lastSeenNano.Load())
			if now.Sub(last) > s.opts.HeartbeatTimeout {
				_ = s.Close()
				return
			}
			var ts [8]byte
			binary.BigEndian.PutUint64(ts[:], uint64(now.UnixNano()))
			if err := s.sendFrame(Frame{Type: FramePing, Payload: ts[:]}); err != nil {
				_ = s.Close()
				return
			}
		}
	}
}

// Stream implements net.Conn over one multiplexed stream inside a MuxSession.
type Stream struct {
	session *MuxSession
	id      uint32

	notifyCh chan struct{}
	closedCh chan struct{}

	mu          sync.Mutex
	queue       [][]byte
	queuedBytes int
	readBuf     []byte
	remoteEOF   bool
	writeEOF    bool
	closed      bool
	readDeadl   time.Time
	writeDeadl  time.Time
}

func newStream(sess *MuxSession, id uint32) *Stream {
	return &Stream{
		session:  sess,
		id:       id,
		notifyCh: make(chan struct{}, 1),
		closedCh: make(chan struct{}),
	}
}

func (st *Stream) signalReadable() {
	select {
	case st.notifyCh <- struct{}{}:
	default:
	}
}

// Accept acknowledges an incoming StreamOpen to the remote peer.
func (st *Stream) Accept() {
	st.session.sendOpenAck(st.id, true, "")
}

// pushData appends one frame payload to the stream's non-blocking receive queue.
// Returns false if the per-stream buffer cap would be exceeded (caller should RST this stream).
func (st *Stream) pushData(data []byte) bool {
	if len(data) == 0 {
		return true
	}
	st.mu.Lock()
	if st.closed || st.remoteEOF {
		st.mu.Unlock()
		return true
	}
	if st.queuedBytes+len(data) > maxStreamBufferBytes {
		st.mu.Unlock()
		return false
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	st.queue = append(st.queue, cp)
	st.queuedBytes += len(cp)
	st.mu.Unlock()
	st.signalReadable()
	return true
}

func (st *Stream) markRemoteEOF() {
	st.mu.Lock()
	st.remoteEOF = true
	st.mu.Unlock()
	st.signalReadable()
}

func (st *Stream) forceClose() {
	st.mu.Lock()
	if !st.closed {
		st.closed = true
		st.remoteEOF = true
		st.queue = nil
		st.queuedBytes = 0
		st.readBuf = nil
		close(st.closedCh)
	}
	st.mu.Unlock()
	st.signalReadable()
}

func (st *Stream) Read(p []byte) (int, error) {
	for {
		st.mu.Lock()
		if len(st.readBuf) > 0 {
			n := copy(p, st.readBuf)
			st.readBuf = st.readBuf[n:]
			st.mu.Unlock()
			return n, nil
		}
		if len(st.queue) > 0 {
			chunk := st.queue[0]
			st.queue[0] = nil
			st.queue = st.queue[1:]
			st.queuedBytes -= len(chunk)
			n := copy(p, chunk)
			if n < len(chunk) {
				st.readBuf = chunk[n:]
			}
			st.mu.Unlock()
			return n, nil
		}
		if st.closed || st.remoteEOF {
			st.mu.Unlock()
			return 0, io.EOF
		}
		dl := st.readDeadl
		st.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, timeoutError{}
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case <-st.notifyCh:
			if timer != nil {
				timer.Stop()
			}
		case <-st.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		case <-timerCh:
			return 0, timeoutError{}
		}
	}
}

// ReadDatagram reads one complete framed UDP datagram from the stream without splitting boundaries.
func (st *Stream) ReadDatagram(p []byte) (int, error) {
	for {
		st.mu.Lock()
		if len(st.queue) > 0 {
			chunk := st.queue[0]
			st.queue[0] = nil
			st.queue = st.queue[1:]
			st.queuedBytes -= len(chunk)
			st.mu.Unlock()
			n := copy(p, chunk)
			return n, nil
		}
		if st.closed || st.remoteEOF {
			st.mu.Unlock()
			return 0, io.EOF
		}
		dl := st.readDeadl
		st.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, timeoutError{}
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case <-st.notifyCh:
			if timer != nil {
				timer.Stop()
			}
		case <-st.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, io.EOF
		case <-timerCh:
			return 0, timeoutError{}
		}
	}
}

// WriteDatagram writes one UDP datagram inside a single binary frame (up to MaxUDPDatagramBytes)
// so datagram boundaries are preserved end-to-end.
func (st *Stream) WriteDatagram(p []byte) (int, error) {
	if len(p) > MaxUDPDatagramBytes {
		return 0, fmt.Errorf("revtunnel: datagram %d exceeds %d bytes", len(p), MaxUDPDatagramBytes)
	}
	st.mu.Lock()
	if st.closed || st.writeEOF {
		st.mu.Unlock()
		return 0, net.ErrClosed
	}
	dl := st.writeDeadl
	st.mu.Unlock()

	if err := st.session.sendFrameDeadline(Frame{
		Type:     FrameStreamData,
		StreamID: st.id,
		Payload:  p,
	}, dl); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (st *Stream) Write(p []byte) (int, error) {
	st.mu.Lock()
	if st.closed || st.writeEOF {
		st.mu.Unlock()
		return 0, net.ErrClosed
	}
	dl := st.writeDeadl
	st.mu.Unlock()

	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > MaxChunkBytes {
			chunk = p[:MaxChunkBytes]
		}
		if err := st.session.sendFrameDeadline(Frame{
			Type:     FrameStreamData,
			StreamID: st.id,
			Payload:  chunk,
		}, dl); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

// CloseWrite half-closes the write direction of the stream, sending FlagEOF to the peer.
func (st *Stream) CloseWrite() error {
	st.mu.Lock()
	if st.writeEOF || st.closed {
		st.mu.Unlock()
		return nil
	}
	st.writeEOF = true
	st.mu.Unlock()
	return st.session.sendFrame(Frame{Type: FrameStreamClose, Flags: FlagEOF, StreamID: st.id})
}

func (st *Stream) Close() error {
	st.mu.Lock()
	already := st.closed
	st.mu.Unlock()
	if !already {
		_ = st.session.sendFrame(Frame{Type: FrameStreamClose, Flags: FlagEOF, StreamID: st.id})
	}
	st.forceClose()
	st.session.removeStream(st.id)
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return st.session.conn.LocalAddr() }
func (st *Stream) RemoteAddr() net.Addr { return st.session.conn.RemoteAddr() }

func (st *Stream) SetDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDeadl = t
	st.writeDeadl = t
	st.mu.Unlock()
	return nil
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	st.mu.Lock()
	st.readDeadl = t
	st.mu.Unlock()
	return nil
}

func (st *Stream) SetWriteDeadline(t time.Time) error {
	st.mu.Lock()
	st.writeDeadl = t
	st.mu.Unlock()
	return nil
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "revtunnel: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }
