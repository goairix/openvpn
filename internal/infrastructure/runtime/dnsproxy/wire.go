// Package dnsproxy implements a pure-Go RFC 1035 permission-aware private DNS proxy for the VPN gateway.
package dnsproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	// MaxUDPPacketSize caps incoming UDP DNS messages to prevent memory abuse.
	MaxUDPPacketSize = 4096
	maxPointerJumps  = 16
	maxDomainLen     = 253

	RCodeNoError  uint8 = 0
	RCodeFormErr  uint8 = 1
	RCodeServFail uint8 = 2
	RCodeNXDomain uint8 = 3
	RCodeRefused  uint8 = 5

	QTypeA     uint16 = 1
	QTypeNS    uint16 = 2
	QTypeCNAME uint16 = 5
	QTypeSOA   uint16 = 6
	QTypePTR   uint16 = 12
	QTypeMX    uint16 = 15
	QTypeTXT   uint16 = 16
	QTypeAAAA  uint16 = 28
	QTypeSRV   uint16 = 33
	QTypeHTTPS uint16 = 65
)

var (
	ErrTruncatedPacket = errors.New("dns: truncated packet")
	ErrInvalidQuery    = errors.New("dns: invalid query")
	ErrPointerLoop     = errors.New("dns: name compression pointer loop")
)

// Question represents the first parsed question in an RFC 1035 DNS query.
type Question struct {
	ID          uint16
	Flags       uint16
	Name        string
	Type        uint16
	Class       uint16
	QuestionEnd int
}

// ParseQuery strictly validates and decodes the first question of a DNS query packet.
func ParseQuery(packet []byte) (Question, error) {
	if len(packet) < 12 || len(packet) > MaxUDPPacketSize {
		return Question{}, ErrTruncatedPacket
	}
	id := binary.BigEndian.Uint16(packet[0:2])
	flags := binary.BigEndian.Uint16(packet[2:4])
	if flags&0x8000 != 0 {
		return Question{}, ErrInvalidQuery
	}
	qdCount := binary.BigEndian.Uint16(packet[4:6])
	if qdCount == 0 {
		return Question{}, ErrInvalidQuery
	}
	name, next, err := decodeName(packet, 12)
	if err != nil {
		return Question{}, err
	}
	if next+4 > len(packet) {
		return Question{}, ErrTruncatedPacket
	}
	qtype := binary.BigEndian.Uint16(packet[next : next+2])
	qclass := binary.BigEndian.Uint16(packet[next+2 : next+4])
	return Question{
		ID:          id,
		Flags:       flags,
		Name:        strings.ToLower(name),
		Type:        qtype,
		Class:       qclass,
		QuestionEnd: next + 4,
	}, nil
}

// BuildResponse constructs a valid RFC 1035 DNS response echoing q with rcode and optional A/AAAA answers.
func BuildResponse(req []byte, q Question, rcode uint8, answers []netip.Addr, ttl uint32) ([]byte, error) {
	if len(req) < 12 || q.QuestionEnd < 12 || q.QuestionEnd > len(req) {
		return nil, ErrTruncatedPacket
	}
	filtered := make([]netip.Addr, 0, len(answers))
	for _, ip := range answers {
		if q.Type == QTypeA && ip.Is4() {
			filtered = append(filtered, ip)
		} else if q.Type == QTypeAAAA && ip.Is6() {
			filtered = append(filtered, ip)
		}
	}
	if ttl == 0 {
		ttl = 60
	}
	resp := make([]byte, 0, q.QuestionEnd+len(filtered)*28)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], q.ID)
	// QR=1, preserve OPCODE & RD from request, set RA=1, set RCODE.
	respFlags := uint16(0x8080) | (q.Flags & 0x7900) | uint16(rcode&0x0F)
	binary.BigEndian.PutUint16(hdr[2:4], respFlags)
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(filtered)))
	resp = append(resp, hdr[:]...)
	resp = append(resp, req[12:q.QuestionEnd]...)

	for _, ip := range filtered {
		// Pointer to QNAME at offset 12 (0xC00C).
		resp = append(resp, 0xC0, 0x0C)
		var rrHdr [10]byte
		if ip.Is4() {
			binary.BigEndian.PutUint16(rrHdr[0:2], QTypeA)
			binary.BigEndian.PutUint16(rrHdr[2:4], 1) // IN
			binary.BigEndian.PutUint32(rrHdr[4:8], ttl)
			binary.BigEndian.PutUint16(rrHdr[8:10], 4)
			b4 := ip.As4()
			resp = append(resp, rrHdr[:]...)
			resp = append(resp, b4[:]...)
		} else {
			binary.BigEndian.PutUint16(rrHdr[0:2], QTypeAAAA)
			binary.BigEndian.PutUint16(rrHdr[2:4], 1) // IN
			binary.BigEndian.PutUint32(rrHdr[4:8], ttl)
			binary.BigEndian.PutUint16(rrHdr[8:10], 16)
			b16 := ip.As16()
			resp = append(resp, rrHdr[:]...)
			resp = append(resp, b16[:]...)
		}
	}
	return resp, nil
}

// BuildHeaderError builds a minimal error response (e.g. FORMERR) when a packet has a valid 12-byte header.
func BuildHeaderError(req []byte, rcode uint8) []byte {
	if len(req) < 12 {
		return nil
	}
	var hdr [12]byte
	copy(hdr[0:2], req[0:2])
	reqFlags := binary.BigEndian.Uint16(req[2:4])
	respFlags := uint16(0x8080) | (reqFlags & 0x7900) | uint16(rcode&0x0F)
	binary.BigEndian.PutUint16(hdr[2:4], respFlags)
	return hdr[:]
}

// ExtractAnswerIPs parses an upstream RFC 1035 response and extracts its RCODE and all A/AAAA answer IPs.
func ExtractAnswerIPs(resp []byte) (uint8, []netip.Addr, error) {
	rcode, ips, _, err := ExtractAnswerIPsWithTTL(resp)
	return rcode, ips, err
}

// ExtractAnswerIPsWithTTL parses an upstream RFC 1035 response and extracts its RCODE, A/AAAA answer IPs,
// and the minimum RR TTL in seconds across those records (0 if none present).
func ExtractAnswerIPsWithTTL(resp []byte) (uint8, []netip.Addr, uint32, error) {
	if len(resp) < 12 || len(resp) > MaxUDPPacketSize {
		return 0, nil, 0, ErrTruncatedPacket
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	rcode := uint8(flags & 0x0F)
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, err := decodeName(resp, off)
		if err != nil {
			return rcode, nil, 0, err
		}
		if next+4 > len(resp) {
			return rcode, nil, 0, ErrTruncatedPacket
		}
		off = next + 4
	}
	ips := make([]netip.Addr, 0, anCount)
	var minTTL uint32
	hasTTL := false
	for i := 0; i < anCount; i++ {
		_, next, err := decodeName(resp, off)
		if err != nil {
			return rcode, ips, minTTL, err
		}
		if next+10 > len(resp) {
			return rcode, ips, minTTL, ErrTruncatedPacket
		}
		rrType := binary.BigEndian.Uint16(resp[next : next+2])
		rrTTL := binary.BigEndian.Uint32(resp[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rStart := next + 10
		rEnd := rStart + rdLen
		if rEnd > len(resp) {
			return rcode, ips, minTTL, ErrTruncatedPacket
		}
		switch {
		case rrType == QTypeA && rdLen == 4:
			var b [4]byte
			copy(b[:], resp[rStart:rEnd])
			ips = append(ips, netip.AddrFrom4(b))
			if !hasTTL || rrTTL < minTTL {
				minTTL = rrTTL
				hasTTL = true
			}
		case rrType == QTypeAAAA && rdLen == 16:
			var b [16]byte
			copy(b[:], resp[rStart:rEnd])
			ips = append(ips, netip.AddrFrom16(b))
			if !hasTTL || rrTTL < minTTL {
				minTTL = rrTTL
				hasTTL = true
			}
		}
		off = rEnd
	}
	return rcode, ips, minTTL, nil
}

// QTypeName returns the human-readable DNS RR type mnemonic.
func QTypeName(qtype uint16) string {
	switch qtype {
	case QTypeA:
		return "A"
	case QTypeNS:
		return "NS"
	case QTypeCNAME:
		return "CNAME"
	case QTypeSOA:
		return "SOA"
	case QTypePTR:
		return "PTR"
	case QTypeMX:
		return "MX"
	case QTypeTXT:
		return "TXT"
	case QTypeAAAA:
		return "AAAA"
	case QTypeSRV:
		return "SRV"
	case QTypeHTTPS:
		return "HTTPS"
	default:
		return fmt.Sprintf("TYPE%d", qtype)
	}
}

func decodeName(packet []byte, start int) (string, int, error) {
	var labels []string
	totalLen := 0
	pos := start
	nextAfter := -1
	jumps := 0

	for {
		if pos >= len(packet) {
			return "", 0, ErrTruncatedPacket
		}
		b := packet[pos]
		if b == 0 {
			if nextAfter < 0 {
				nextAfter = pos + 1
			}
			break
		}
		if b&0xC0 == 0xC0 {
			if pos+1 >= len(packet) {
				return "", 0, ErrTruncatedPacket
			}
			jumps++
			if jumps > maxPointerJumps {
				return "", 0, ErrPointerLoop
			}
			ptr := int(binary.BigEndian.Uint16(packet[pos:pos+2]) & 0x3FFF)
			if ptr >= len(packet) || ptr == pos {
				return "", 0, ErrPointerLoop
			}
			if nextAfter < 0 {
				nextAfter = pos + 2
			}
			pos = ptr
			continue
		}
		if b&0xC0 != 0 {
			return "", 0, ErrInvalidQuery
		}
		labelLen := int(b)
		if labelLen > 63 || pos+1+labelLen > len(packet) {
			return "", 0, ErrTruncatedPacket
		}
		totalLen += labelLen
		if len(labels) > 0 {
			totalLen++
		}
		if totalLen > maxDomainLen {
			return "", 0, ErrInvalidQuery
		}
		labels = append(labels, string(packet[pos+1:pos+1+labelLen]))
		pos += 1 + labelLen
	}
	return strings.Join(labels, "."), nextAfter, nil
}
