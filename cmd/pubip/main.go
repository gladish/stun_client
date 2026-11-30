package main

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"
)

const (
	defaultServer = "stun1.l.google.com"
	defaultPort   = 19302
	headerSize    = 20
	magicCookie   = 0x2112a442
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "pubip:", err)
		os.Exit(1)
	}
}

func run() error {
	var server, iface string
	var port, attempts, timeoutMS int
	var ipv4, ipv6, verbose, help bool
	flag.StringVar(&server, "server", defaultServer, "STUN server hostname or IP")
	flag.StringVar(&server, "s", defaultServer, "alias for -server")
	flag.IntVar(&port, "port", defaultPort, "STUN server UDP port")
	flag.IntVar(&port, "p", defaultPort, "alias for -port")
	flag.StringVar(&iface, "interface", "", "local network interface")
	flag.StringVar(&iface, "i", "", "alias for -interface")
	flag.IntVar(&attempts, "retries", 3, "number of attempts per server address")
	flag.IntVar(&attempts, "r", 3, "alias for -retries")
	flag.IntVar(&timeoutMS, "timeout", 200, "timeout per attempt in milliseconds")
	flag.IntVar(&timeoutMS, "t", 200, "alias for -timeout")
	flag.BoolVar(&ipv4, "4", false, "use IPv4 (default)")
	flag.BoolVar(&ipv6, "6", false, "use IPv6")
	flag.BoolVar(&verbose, "verbose", false, "print request diagnostics to stderr")
	flag.BoolVar(&verbose, "v", false, "alias for -verbose")
	flag.BoolVar(&help, "help", false, "show usage")
	flag.Parse()
	if help {
		flag.Usage()
		return nil
	}
	if flag.NArg() != 0 || server == "" || port < 1 || port > 65535 ||
		attempts < 1 || timeoutMS < 1 || int64(timeoutMS) > (1<<63-1)/int64(time.Millisecond) || ipv4 && ipv6 {
		return errors.New("invalid arguments (see pubip -h)")
	}

	network, ipNetwork := "udp4", "ip4"
	if ipv6 {
		network, ipNetwork = "udp6", "ip6"
	}
	var local *net.UDPAddr
	if iface != "" {
		var err error
		local, err = interfaceAddress(iface, ipv6)
		if err != nil {
			return err
		}
	}
	address, err := net.ResolveIPAddr(ipNetwork, server)
	if err != nil {
		return err
	}
	remote := &net.UDPAddr{IP: address.IP, Zone: address.Zone, Port: port}
	if verbose {
		fmt.Fprintf(os.Stderr, "pubip: querying %s (%s)\n", net.JoinHostPort(server, strconv.Itoa(port)), remote)
	}
	ip, err := query(network, local, remote, attempts, time.Duration(timeoutMS)*time.Millisecond)
	if err != nil {
		return err
	}
	_, err = fmt.Println(ip)
	return err
}

func interfaceAddress(name string, ipv6 bool) (*net.UDPAddr, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, addr := range addresses {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil || prefix.Addr().Is6() != ipv6 {
			continue
		}
		ip := prefix.Addr()
		local := &net.UDPAddr{IP: ip.AsSlice()}
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			local.Zone = name
		}
		return local, nil
	}
	return nil, fmt.Errorf("no address of the requested family on interface %q", name)
}

func query(network string, local, remote *net.UDPAddr, attempts int, timeout time.Duration) (netip.Addr, error) {
	conn, err := net.DialUDP(network, local, remote)
	if err != nil {
		return netip.Addr{}, err
	}
	defer conn.Close()

	var request [headerSize]byte
	binary.BigEndian.PutUint16(request[:2], 0x0001)
	binary.BigEndian.PutUint32(request[4:8], magicCookie)
	if _, err := rand.Read(request[8:]); err != nil {
		return netip.Addr{}, err
	}

	response := make([]byte, 65535)
	for attempt := 0; attempt < attempts; attempt++ {
		if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
			return netip.Addr{}, err
		}
		if _, err := conn.Write(request[:]); err != nil {
			return netip.Addr{}, err
		}
		for {
			n, err := conn.Read(response)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return netip.Addr{}, err
			}
			packet := response[:n]
			if len(packet) >= headerSize && bytes.Equal(packet[4:headerSize], request[4:]) {
				return mappedAddress(packet)
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("no STUN binding response from %s after %d attempts", remote, attempts)
}

func mappedAddress(packet []byte) (netip.Addr, error) {
	if binary.BigEndian.Uint16(packet[:2]) != 0x0101 {
		return netip.Addr{}, errors.New("STUN binding request failed")
	}
	attrs := packet[headerSize:]
	if int(binary.BigEndian.Uint16(packet[2:4])) != len(attrs) || len(attrs)%4 != 0 {
		return netip.Addr{}, errors.New("invalid STUN response length")
	}
	var mapped, xorMapped netip.Addr
	for len(attrs) != 0 {
		kind := binary.BigEndian.Uint16(attrs[:2])
		size := int(binary.BigEndian.Uint16(attrs[2:4]))
		paddedSize := (size + 3) &^ 3
		if paddedSize > len(attrs)-4 {
			return netip.Addr{}, errors.New("truncated STUN attribute")
		}
		if (kind == 0x0001 || kind == 0x0020) && size >= 4 {
			value := attrs[4 : 4+size]
			if value[1] == 1 && size == 8 || value[1] == 2 && size == 20 {
				ip := value[4:]
				if kind == 0x0020 {
					for i := range ip {
						ip[i] ^= packet[4+i]
					}
					xorMapped, _ = netip.AddrFromSlice(ip)
				} else {
					mapped, _ = netip.AddrFromSlice(ip)
				}
			}
		}
		attrs = attrs[4+paddedSize:]
	}
	if xorMapped.IsValid() {
		return xorMapped, nil
	}
	if mapped.IsValid() {
		return mapped, nil
	}
	return netip.Addr{}, errors.New("STUN response did not contain a mapped IP address")
}
