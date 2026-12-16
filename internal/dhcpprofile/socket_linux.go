//go:build linux

package dhcpprofile

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

type rawReader struct {
	fd        int
	data, aux []byte
	once      sync.Once
}

func (r *rawReader) close() { r.once.Do(func() { _ = unix.Close(r.fd) }) }

func openCapture(g inputGroup) (reader, error) {
	iface, err := net.InterfaceByName(g.iface)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 {
		return nil, errors.New("capture interface is down")
	}
	code, err := bpf.Assemble(dhcpFilter())
	if err != nil {
		return nil, err
	}
	filter := make([]unix.SockFilter, len(code))
	for i, ins := range code {
		filter[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	// Protocol zero keeps the socket inactive until the filter and interface are set.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	r := &rawReader{fd: fd, data: make([]byte, 65557), aux: make([]byte, unix.CmsgSpace(20))}
	ok := false
	defer func() {
		if !ok {
			r.close()
		}
	}()
	prog := &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, prog); err != nil {
		return nil, err
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_LOCK_FILTER, 1); err != nil {
		return nil, err
	}
	if err = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
		return nil, err
	}
	var eth [2]byte
	binary.BigEndian.PutUint16(eth[:], unix.ETH_P_ALL)
	if err = unix.Bind(fd, &unix.SockaddrLinklayer{Ifindex: iface.Index, Protocol: binary.NativeEndian.Uint16(eth[:])}); err != nil {
		return nil, err
	}
	if g.promisc {
		err = unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, &unix.PacketMreq{Ifindex: int32(iface.Index), Type: unix.PACKET_MR_PROMISC})
		if err != nil {
			return nil, err
		}
	}
	ok = true
	return r, nil
}

func (r *rawReader) next(ctx context.Context) (datagram, error) {
	fds := []unix.PollFd{{Fd: int32(r.fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		n, err := unix.Poll(fds, 250)
		if errors.Is(err, unix.EINTR) || (n == 0 && err == nil) {
			continue
		}
		if err != nil {
			return datagram{}, err
		}
		if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return datagram{}, errors.New("capture interface unavailable")
		}
		count, olen, flags, from, err := unix.Recvmsg(r.fd, r.data, r.aux, 0)
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return datagram{}, err
		}
		ll, ok := from.(*unix.SockaddrLinklayer)
		if !ok || ll.Pkttype == unix.PACKET_OUTGOING || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
			continue
		}
		var vlan int
		msgs, err := unix.ParseSocketControlMessage(r.aux[:olen])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if m.Header.Level == unix.SOL_PACKET && m.Header.Type == unix.PACKET_AUXDATA && len(m.Data) >= 20 && binary.NativeEndian.Uint32(m.Data)&unix.TP_STATUS_VLAN_VALID != 0 {
				vlan = int(binary.NativeEndian.Uint16(m.Data[16:]) & 0xfff)
			}
		}
		if p, ok := ethernetDatagram(r.data[:count], vlan); ok {
			return p, nil
		}
	}
	return datagram{}, ctx.Err()
}

func openRelay(ctx context.Context, g inputGroup) (reader, error) {
	iface, err := net.InterfaceByName(g.iface)
	if err != nil {
		return nil, err
	}
	if iface.Flags&net.FlagUp == 0 {
		return nil, errors.New("relay interface is down")
	}
	cfg := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if ctl := c.Control(func(fd uintptr) { err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, g.iface) }); ctl != nil {
			return ctl
		}
		return err
	}}
	conn, err := cfg.ListenPacket(ctx, "udp4", g.listen)
	if err != nil {
		return nil, err
	}
	return &udpReader{conn: conn.(*net.UDPConn), buf: make([]byte, maxPayload+1)}, nil
}

type udpReader struct {
	conn *net.UDPConn
	buf  []byte
}

func (r *udpReader) close() { _ = r.conn.Close() }
func (r *udpReader) next(ctx context.Context) (datagram, error) {
	for ctx.Err() == nil {
		if err := r.conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
			return datagram{}, err
		}
		n, src, err := r.conn.ReadFromUDPAddrPort(r.buf)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			continue
		}
		if err != nil {
			return datagram{}, err
		}
		return datagram{payload: r.buf[:n], src: src.Addr().Unmap()}, nil
	}
	return datagram{}, ctx.Err()
}
