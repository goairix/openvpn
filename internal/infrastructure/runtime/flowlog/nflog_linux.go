//go:build linux

package flowlog

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	nfnlSubsysULog  = 4
	nfulnlMsgPacket = 0
	nfulnlMsgConfig = 1

	nfulnlCfgCmdBind   = 1
	nfulnlCfgCmdPFBind = 3

	nfulnlCfgModeCopyPacket = 2

	nfulaCfgCmd  = 1
	nfulaCfgMode = 2
	nfulaPayload = 9
	nfulaPrefix  = 10
)

// StartReader opens a Linux AF_NETLINK NETLINK_NETFILTER socket bound to NFLOG group 10,
// copying at most 64 bytes per packet (IPv4 + L4 header only), and streams events into agg until ctx is done.
func StartReader(ctx context.Context, agg *Aggregator) {
	if agg == nil {
		return
	}
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER)
	if err != nil {
		log.Printf("flowlog nflog disabled (socket): %v", err)
		<-ctx.Done()
		return
	}
	defer unix.Close(fd)

	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 1<<20)
	tv := unix.NsecToTimeval((500 * time.Millisecond).Nanoseconds())
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, sa); err != nil {
		log.Printf("flowlog nflog disabled (bind): %v", err)
		<-ctx.Done()
		return
	}

	if err := sendNFLOGConfig(fd, NFLOGGroup, NFLOGSnapLen); err != nil {
		log.Printf("flowlog nflog disabled (config group %d): %v", NFLOGGroup, err)
		<-ctx.Done()
		return
	}

	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		if n <= 0 {
			continue
		}
		parseNetlinkBuffer(buf[:n], agg, time.Now().UTC())
	}
}

func sendNFLOGConfig(fd int, group uint16, copyRange uint32) error {
	// 1) Bind PF_INET
	if err := sendConfigMsg(fd, 0, []nfAttr{
		buildCfgCmdAttr(nfulnlCfgCmdPFBind, unix.AF_INET),
	}); err != nil {
		return err
	}
	// 2) Bind group + set COPY_PACKET with 64-byte snaplen
	if err := sendConfigMsg(fd, group, []nfAttr{
		buildCfgCmdAttr(nfulnlCfgCmdBind, 0),
		buildCfgModeAttr(copyRange, nfulnlCfgModeCopyPacket),
	}); err != nil {
		return err
	}
	return nil
}

type nfAttr struct {
	typ  uint16
	data []byte
}

func buildCfgCmdAttr(cmd uint8, pf uint16) nfAttr {
	var b [4]byte
	b[0] = cmd
	binary.BigEndian.PutUint16(b[2:4], pf)
	return nfAttr{typ: nfulaCfgCmd, data: b[:]}
}

func buildCfgModeAttr(copyRange uint32, mode uint8) nfAttr {
	var b [6]byte
	binary.BigEndian.PutUint32(b[0:4], copyRange)
	b[4] = mode
	return nfAttr{typ: nfulaCfgMode, data: b[:]}
}

func sendConfigMsg(fd int, group uint16, attrs []nfAttr) error {
	var body bytes.Buffer
	// nfgenmsg (4 bytes): nfgen_family, version, res_id (big-endian group)
	var gen [4]byte
	gen[0] = unix.AF_INET
	gen[1] = 0 // NFNETLINK_V0
	binary.BigEndian.PutUint16(gen[2:4], group)
	body.Write(gen[:])

	for _, a := range attrs {
		attrLen := uint16(4 + len(a.data))
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], attrLen)
		binary.LittleEndian.PutUint16(hdr[2:4], a.typ)
		body.Write(hdr[:])
		body.Write(a.data)
		for pad := (4 - (len(a.data) % 4)) % 4; pad > 0; pad-- {
			body.WriteByte(0)
		}
	}

	totalLen := uint32(16 + body.Len())
	var nlHdr [16]byte
	binary.LittleEndian.PutUint32(nlHdr[0:4], totalLen)
	binary.LittleEndian.PutUint16(nlHdr[4:6], (nfnlSubsysULog<<8)|nfulnlMsgConfig)
	binary.LittleEndian.PutUint16(nlHdr[6:8], unix.NLM_F_REQUEST)
	binary.LittleEndian.PutUint32(nlHdr[8:12], 1)
	binary.LittleEndian.PutUint32(nlHdr[12:16], 0)

	msg := append(nlHdr[:], body.Bytes()...)
	return unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}

func parseNetlinkBuffer(raw []byte, agg *Aggregator, now time.Time) {
	offset := 0
	for offset+16 <= len(raw) {
		msgLen := int(binary.LittleEndian.Uint32(raw[offset : offset+4]))
		msgType := binary.LittleEndian.Uint16(raw[offset+4 : offset+6])
		if msgLen < 16 || offset+msgLen > len(raw) {
			break
		}
		if msgType == (nfnlSubsysULog<<8)|nfulnlMsgPacket && msgLen >= 20 {
			attrBuf := raw[offset+20 : offset+msgLen]
			var prefix string
			var payload []byte
			for pos := 0; pos+4 <= len(attrBuf); {
				aLen := int(binary.LittleEndian.Uint16(attrBuf[pos : pos+2]))
				aType := binary.LittleEndian.Uint16(attrBuf[pos+2:pos+4]) & 0x7fff
				if aLen < 4 || pos+aLen > len(attrBuf) {
					break
				}
				val := attrBuf[pos+4 : pos+aLen]
				switch aType {
				case nfulaPrefix:
					prefix = string(bytes.TrimRight(val, "\x00"))
				case nfulaPayload:
					payload = val
				}
				pos += (aLen + 3) &^ 3
			}
			if prefix != "" && len(payload) >= 20 {
				agg.RecordPacket(prefix, payload, now)
			}
		}
		offset += (msgLen + 3) &^ 3
	}
}
