package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

func ServeSocks5(ln net.Listener, b *Balancer) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go b.handleSocks5(c)
	}
}

func socksReply(c net.Conn, rep byte) {
	c.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
}

func (b *Balancer) handleSocks5(c net.Conn) {
	c.SetDeadline(time.Now().Add(15 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] == 0 {
		c.Close()
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		c.Close()
		return
	}
	if !bytes.Contains(methods, []byte{0x00}) {
		c.Write([]byte{0x05, 0xff})
		c.Close()
		return
	}
	c.Write([]byte{0x05, 0x00})

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 || req[2] != 0 {
		c.Close()
		return
	}
	if req[1] != 0x01 && req[1] != 0x03 { // CONNECT + UDP ASSOCIATE
		socksReply(c, repCmdUnsupported)
		c.Close()
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var a [4]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			c.Close()
			return
		}
		host = net.IP(a[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil || l[0] == 0 {
			c.Close()
			return
		}
		name := make([]byte, l[0])
		if _, err := io.ReadFull(c, name); err != nil {
			c.Close()
			return
		}
		host = string(name)
	case 0x04:
		var a [16]byte
		if _, err := io.ReadFull(c, a[:]); err != nil {
			c.Close()
			return
		}
		host = net.IP(a[:]).String()
	default:
		socksReply(c, repAtypUnsupported)
		c.Close()
		return
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		c.Close()
		return
	}
	port := int(binary.BigEndian.Uint16(p[:]))
	if req[1] == 0x03 {
		b.handleUDPAssociate(c)
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	up, sl, fam, err := b.DialTCP(ctx, host, port)
	if err != nil {
		rep := byte(repFailure)
		var de *dialError
		if errors.As(err, &de) {
			rep = de.rep
		}
		socksReply(c, rep)
		c.Close()
		return
	}
	c.SetDeadline(time.Time{})
	socksReply(c, repOK)
	relay(c, up, sl, fam, b.S, GroupKey("", host))
}

// handleUDPAssociate relays SOCKS5 UDP datagrams. Each destination gets its own
// Balancer.ListenUDPFlow socket, so a QUIC/Hysteria flow is pinned to one network
// and counted in the balancing, exactly like a TCP flow.
func (b *Balancer) handleUDPAssociate(c net.Conn) {
	defer c.Close()
	relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		socksReply(c, repFailure)
		return
	}
	defer relay.Close()
	addr := relay.LocalAddr().(*net.UDPAddr)
	rep := []byte{0x05, repOK, 0x00, 0x01, 127, 0, 0, 1, byte(addr.Port >> 8), byte(addr.Port)}
	if _, err := c.Write(rep); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	// Association lives as long as the TCP control connection.
	go func() {
		io.Copy(io.Discard, c)
		relay.Close()
	}()
	var mu sync.Mutex
	flows := map[string]net.PacketConn{}
	defer func() {
		mu.Lock()
		for _, pc := range flows {
			pc.Close()
		}
		mu.Unlock()
	}()
	buf := make([]byte, 65535)
	for {
		n, client, err := relay.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 { // RSV + FRAG unsupported
			continue
		}
		host, port, hdr, ok := parseSocksAddr(buf[3:n])
		if !ok {
			continue
		}
		payload := append([]byte(nil), buf[3+hdr:n]...)
		dest := net.JoinHostPort(host, strconv.Itoa(port))
		mu.Lock()
		pc, exists := flows[dest]
		mu.Unlock()
		if !exists {
			f := Fam4
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				f = Fam6
			}
			npc, err := b.ListenUDPFlow(context.Background(), f, "", host)
			if err != nil {
				continue
			}
			pc = npc
			mu.Lock()
			flows[dest] = pc
			mu.Unlock()
			go func(pc net.PacketConn, dest string) {
				rb := make([]byte, 65535)
				for {
					m, from, err := pc.ReadFrom(rb)
					if err != nil {
						return
					}
					ua, ok := from.(*net.UDPAddr)
					if !ok {
						continue
					}
					out := []byte{0, 0, 0}
					if ip4 := ua.IP.To4(); ip4 != nil {
						out = append(out, 0x01)
						out = append(out, ip4...)
					} else {
						out = append(out, 0x04)
						out = append(out, ua.IP.To16()...)
					}
					out = append(out, byte(ua.Port>>8), byte(ua.Port))
					out = append(out, rb[:m]...)
					relay.WriteTo(out, client)
				}
			}(pc, dest)
		}
		target := host
		if net.ParseIP(host) == nil {
			// Resolve through any pinned network DNS; fall back to system.
			if ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip4", host); err == nil && len(ips) > 0 {
				target = ips[0].String()
			}
		}
		ua, err := net.ResolveUDPAddr("udp", net.JoinHostPort(target, strconv.Itoa(port)))
		if err != nil {
			continue
		}
		pc.WriteTo(payload, ua)
	}
}

func parseSocksAddr(b []byte) (host string, port int, hdr int, ok bool) {
	if len(b) < 1 {
		return "", 0, 0, false
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return "", 0, 0, false
		}
		return net.IP(b[1:5]).String(), int(binary.BigEndian.Uint16(b[5:7])), 7, true
	case 0x03:
		if len(b) < 2 || len(b) < 2+int(b[1])+2 {
			return "", 0, 0, false
		}
		l := int(b[1])
		return string(b[2 : 2+l]), int(binary.BigEndian.Uint16(b[2+l : 4+l])), 4 + l, true
	case 0x04:
		if len(b) < 19 {
			return "", 0, 0, false
		}
		return net.IP(b[1:17]).String(), int(binary.BigEndian.Uint16(b[17:19])), 19, true
	}
	return "", 0, 0, false
}
