package egressproxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

const (
	socks5Version        byte = 0x05
	socks5AuthUserPass   byte = 0x02
	socks5AuthNoAccept   byte = 0xFF
	socks5UserPassVer    byte = 0x01
	socks5CmdConnect     byte = 0x01
	socks5AtypIPv4       byte = 0x01
	socks5AtypDomain     byte = 0x03
	socks5AtypIPv6       byte = 0x04
	socks5RepSucceeded   byte = 0x00
	socks5RepGeneralFail byte = 0x01
	socks5RepNotAllowed  byte = 0x02
	socks5RepHostUnreach byte = 0x04
	socks5RepCmdUnsup    byte = 0x07
	socks5RepAtypUnsup   byte = 0x08
)

func (s *Server) serveSOCKS5(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			logAcceptErr("socks5", ctx, err)
			return
		}
		go s.handleSOCKS5Conn(ctx, conn)
	}
}

func (s *Server) handleSOCKS5Conn(ctx context.Context, conn net.Conn) {
	s.trackConn(conn)
	defer func() {
		s.untrackConn(conn)
		_ = conn.Close()
	}()
	srcIP := remoteIPString(conn.RemoteAddr())
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	// 1. Greeting: VER(1) + NMETHODS(1) + METHODS(N)
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != socks5Version || hdr[1] == 0 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	supportsUserPass := false
	for _, m := range methods {
		if m == socks5AuthUserPass {
			supportsUserPass = true
			break
		}
	}
	if !supportsUserPass {
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, socks5AuthUserPass}); err != nil {
		return
	}

	// 2. RFC 1929 Username/Password Subnegotiation
	var authHdr [2]byte
	if _, err := io.ReadFull(conn, authHdr[:]); err != nil || authHdr[0] != socks5UserPassVer {
		return
	}
	uBytes := make([]byte, authHdr[1])
	if _, err := io.ReadFull(conn, uBytes); err != nil {
		return
	}
	var pLen [1]byte
	if _, err := io.ReadFull(conn, pLen[:]); err != nil {
		return
	}
	pBytes := make([]byte, pLen[0])
	if _, err := io.ReadFull(conn, pBytes); err != nil {
		return
	}
	cred := Credential{Username: string(uBytes), Secret: string(pBytes)}
	if cred.Secret == "" {
		_, _ = conn.Write([]byte{socks5UserPassVer, 0x01})
		s.recordAudit(netmodel.EdgeLogKindProxySOCKS, cred.Username, srcIP, "SOCKS5", "", "deny", "empty password/token", 0, 0)
		return
	}
	if pa, ok := s.auth.(PreAuthenticator); ok {
		actor, authed, reason, err := pa.Authenticate(ctx, cred, srcIP)
		if err != nil || !authed {
			_, _ = conn.Write([]byte{socks5UserPassVer, 0x01})
			if actor == "" {
				actor = cred.Username
			}
			s.recordAudit(netmodel.EdgeLogKindProxySOCKS, actor, srcIP, "SOCKS5", "", "deny", reason, 0, 0)
			return
		}
	}
	if _, err := conn.Write([]byte{socks5UserPassVer, 0x00}); err != nil {
		return
	}

	// 3. Request: VER(1) + CMD(1) + RSV(1) + ATYP(1) + DST.ADDR + DST.PORT(2)
	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != socks5Version {
		return
	}
	if reqHdr[1] != socks5CmdConnect {
		writeSOCKS5Reply(conn, socks5RepCmdUnsup)
		return
	}

	var host string
	switch reqHdr[3] {
	case socks5AtypIPv4:
		var addr [4]byte
		if _, err := io.ReadFull(conn, addr[:]); err != nil {
			return
		}
		host = net.IP(addr[:]).String()
	case socks5AtypIPv6:
		var addr [16]byte
		if _, err := io.ReadFull(conn, addr[:]); err != nil {
			return
		}
		host = net.IP(addr[:]).String()
	case socks5AtypDomain:
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil || dLen[0] == 0 {
			return
		}
		domain := make([]byte, dLen[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return
		}
		host = string(domain)
	default:
		writeSOCKS5Reply(conn, socks5RepAtypUnsup)
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	targetLabel := net.JoinHostPort(host, strconv.Itoa(int(port)))
	_ = conn.SetDeadline(time.Time{})

	dec, resolved, err := s.resolveAndAuthorize(ctx, cred, host, port, srcIP)
	if err != nil {
		writeSOCKS5Reply(conn, socks5RepGeneralFail)
		return
	}
	if !dec.Authenticated || !dec.Allowed {
		writeSOCKS5Reply(conn, socks5RepNotAllowed)
		actor := dec.Actor
		if actor == "" {
			actor = cred.Username
		}
		s.recordAudit(netmodel.EdgeLogKindProxySOCKS, actor, srcIP, "SOCKS5", targetLabel, "deny", dec.Reason, 0, 0)
		return
	}

	if !s.acquireUserSlot(dec.Actor) {
		writeSOCKS5Reply(conn, socks5RepNotAllowed)
		s.recordAudit(netmodel.EdgeLogKindProxySOCKS, dec.Actor, srcIP, "SOCKS5", targetLabel, "deny", "max concurrent connections exceeded", 0, 0)
		return
	}
	defer s.releaseUserSlot(dec.Actor)

	upstream, err := s.dialTarget(ctx, dec, resolved, port)
	if err != nil {
		writeSOCKS5Reply(conn, socks5RepHostUnreach)
		s.recordAudit(netmodel.EdgeLogKindProxySOCKS, dec.Actor, srcIP, "SOCKS5", targetLabel, "deny", "dial failed: "+err.Error(), 0, 0)
		return
	}
	s.trackConn(upstream)
	defer func() {
		s.untrackConn(upstream)
		_ = upstream.Close()
	}()

	if err := writeSOCKS5Reply(conn, socks5RepSucceeded); err != nil {
		return
	}
	_, idleTimeout := s.currentLimits()
	inB, outB := bridgeCounting(conn, upstream, idleTimeout)
	s.recordAudit(netmodel.EdgeLogKindProxySOCKS, dec.Actor, srcIP, "SOCKS5", targetLabel, "allow", dec.Reason, inB, outB)
}

func writeSOCKS5Reply(conn net.Conn, rep byte) error {
	// VER=5, REP=rep, RSV=0, ATYP=IPv4, BND.ADDR=0.0.0.0, BND.PORT=0
	_, err := conn.Write([]byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}
