package dhcpprofile

import (
	"encoding/binary"
	"net/netip"

	"golang.org/x/net/bpf"
)

const (
	etherIPv4 = 0x0800
	dot1Q     = 0x8100
	dot1AD    = 0x88a8
)

type datagram struct {
	payload []byte
	src     netip.Addr
	vlan    int
}

// ethernetDatagram handles up to two VLAN tags and IPv4 options. No packet bytes
// should outlive the read call. auxVLAN is supplied for driver-stripped tags.
func ethernetDatagram(frame []byte, auxVLAN int) (datagram, bool) {
	if len(frame) < 14 {
		return datagram{}, false
	}
	off := 14
	typ := binary.BigEndian.Uint16(frame[12:])
	vlan := auxVLAN
	for depth := 0; typ == dot1Q || typ == dot1AD; depth++ {
		if depth >= 2 || len(frame) < off+4 {
			return datagram{}, false
		}
		vlan = int(binary.BigEndian.Uint16(frame[off:]) & 0xfff)
		typ = binary.BigEndian.Uint16(frame[off+2:])
		off += 4
	}
	if typ != etherIPv4 || vlan > 4094 || len(frame) < off+20 {
		return datagram{}, false
	}
	ip := frame[off:]
	ihl := int(ip[0]&0xf) * 4
	total := int(binary.BigEndian.Uint16(ip[2:]))
	if ip[0]>>4 != 4 || ihl < 20 || total < ihl+8 || total > len(ip) || ip[9] != 17 || binary.BigEndian.Uint16(ip[6:])&0x3fff != 0 {
		return datagram{}, false
	}
	u := ip[ihl:total]
	srcPort := binary.BigEndian.Uint16(u)
	if srcPort != 67 && srcPort != 68 || binary.BigEndian.Uint16(u[2:]) != 67 || int(binary.BigEndian.Uint16(u[4:])) != len(u) {
		return datagram{}, false
	}
	return datagram{payload: u[8:], src: netip.AddrFrom4([4]byte(ip[12:16])), vlan: vlan}, true
}

// The packet socket attaches this classic BPF program before binding to the NIC.
// Each EtherType branch uses its own constant offset; the UDP offset then uses IHL.
func dhcpFilter() []bpf.Instruction {
	var code []bpf.Instruction
	deny := bpf.RetConstant{Val: 0}
	for depth := 0; depth <= 2; depth++ {
		l3 := uint32(14 + depth*4)
		path := []bpf.Instruction{
			bpf.LoadAbsolute{Off: l3, Size: 1}, bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x40, SkipTrue: 1}, deny,
			bpf.LoadAbsolute{Off: l3 + 9, Size: 1}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: 17, SkipTrue: 1}, deny,
			bpf.LoadAbsolute{Off: l3 + 6, Size: 2}, bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x3fff, SkipFalse: 1}, deny,
			bpf.LoadMemShift{Off: l3}, bpf.LoadIndirect{Off: l3, Size: 2},
			bpf.JumpIf{Cond: bpf.JumpEqual, Val: 68, SkipTrue: 2}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: 67, SkipTrue: 1}, deny,
			bpf.LoadIndirect{Off: l3 + 2, Size: 2}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: 67, SkipTrue: 1}, deny,
			bpf.LoadIndirect{Off: l3 + 8, Size: 1}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: 1, SkipTrue: 1}, deny,
			bpf.LoadIndirect{Off: l3 + 8 + 236, Size: 4}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x63825363, SkipTrue: 1}, deny,
			bpf.RetConstant{Val: 65557},
		}
		code = append(code, bpf.LoadAbsolute{Off: l3 - 2, Size: 2}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: etherIPv4, SkipFalse: uint8(len(path))})
		code = append(code, path...)
		if depth < 2 {
			code = append(code, bpf.JumpIf{Cond: bpf.JumpEqual, Val: dot1AD, SkipTrue: 2}, bpf.JumpIf{Cond: bpf.JumpEqual, Val: dot1Q, SkipTrue: 1}, deny)
		}
	}
	return append(code, deny)
}
