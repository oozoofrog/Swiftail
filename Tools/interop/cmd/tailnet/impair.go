package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

// impairment emulates one full-cone NAT per node on loopback so that Go↔Go and Swift↔Go direct paths cross the same
// impairment. After impairStart, the STUN server reports a per-node proxy socket instead of the node's real magicsock
// address, and Go peers omit local endpoints (TS_DEBUG_OMIT_LOCAL_ADDRS), so peers only learn proxy addresses.
// A datagram from real address A arriving at B's proxy leaves A's proxy toward B's real address, so each direction
// crosses exactly one proxy hop. Loss and delay apply per destination node ("lane"), each lane with its own PRNG, so
// loss toward one node never shifts the loss pattern toward the other. Disco datagrams are delayed but never dropped,
// which keeps magicsock on the proxied path instead of falling back to the unimpaired DERP relay.
type impairment struct {
	mu       sync.Mutex
	enabled  bool
	closed   bool
	mappings map[netip.AddrPort]*natMapping
	names    map[uint16]string
	lanes    map[netip.AddrPort]*lane
	loss     float64
	delay    time.Duration
	seed     uint64
	readers  sync.WaitGroup
	senders  sync.WaitGroup
}

const (
	laneQueuePackets  = 1 << 15
	proxySocketBuffer = 7 << 20
)

type natMapping struct {
	real  netip.AddrPort
	proxy *net.UDPConn
}

type delayedPacket struct {
	at   time.Time
	via  *net.UDPConn
	to   netip.AddrPort
	data []byte
}

type lane struct {
	name     string
	rng      uint64
	queue    chan delayedPacket
	packets  uint64
	bytes    uint64
	lost     uint64
	overflow uint64
	disco    uint64
}

type mappingStatus struct {
	Name  string `json:"name"`
	Real  string `json:"real"`
	Proxy string `json:"proxy"`
}

type laneStatus struct {
	Name     string `json:"name"`
	To       string `json:"to"`
	Packets  uint64 `json:"packets"`
	Bytes    uint64 `json:"bytes"`
	Lost     uint64 `json:"lost"`
	Overflow uint64 `json:"overflow"`
	Disco    uint64 `json:"disco"`
}

func (n *network) executeImpair(c command) (map[string]any, error) {
	m := &n.impair
	switch c.Cmd {
	case "impairStart":
		if len(n.peers) > 0 {
			return nil, errors.New("impairStart must precede addPeer")
		}
		m.mu.Lock()
		m.enabled = true
		m.mu.Unlock()
		envknob.Setenv("TS_DEBUG_OMIT_LOCAL_ADDRS", "true")
		return map[string]any{"event": "impairStart"}, nil
	case "impair":
		loss, delayMs, seed := 0.0, 0.0, uint64(0)
		if c.Loss != nil {
			loss = *c.Loss
		}
		if c.OneWayDelayMs != nil {
			delayMs = *c.OneWayDelayMs
		}
		if c.Seed != nil {
			seed = *c.Seed
		}
		if !(loss >= 0 && loss < 1) {
			return nil, errors.New("loss must be at least 0 and below 1")
		}
		if !(delayMs >= 0 && delayMs <= 1000) {
			return nil, errors.New("oneWayDelayMs must be 0…1000")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if !m.enabled {
			return nil, errors.New("impair requires impairStart")
		}
		m.loss, m.delay, m.seed = loss, time.Duration(delayMs*float64(time.Millisecond)), seed
		for to, l := range m.lanes {
			*l = lane{name: m.nameLocked(to), rng: laneSeed(seed, m.nameLocked(to)), queue: l.queue}
		}
		return map[string]any{"event": "impair", "loss": loss, "oneWayDelayMs": delayMs}, nil
	case "impairStatus":
		m.mu.Lock()
		defer m.mu.Unlock()
		mappings := []mappingStatus{}
		for real, mp := range m.mappings {
			mappings = append(mappings, mappingStatus{Name: m.nameLocked(real), Real: real.String(), Proxy: proxyAddr(mp).String()})
		}
		lanes := []laneStatus{}
		for to, l := range m.lanes {
			lanes = append(lanes, laneStatus{Name: l.name, To: to.String(), Packets: l.packets, Bytes: l.bytes, Lost: l.lost, Overflow: l.overflow, Disco: l.disco})
		}
		slices.SortFunc(mappings, func(a, b mappingStatus) int { return cmp.Compare(a.Real, b.Real) })
		slices.SortFunc(lanes, func(a, b laneStatus) int { return cmp.Compare(a.To, b.To) })
		return map[string]any{"event": "impairStatus", "enabled": m.enabled, "mappings": mappings, "lanes": lanes}, nil
	case "procStats":
		var usage syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
			return nil, err
		}
		cpu := time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
		return map[string]any{"event": "procStats", "cpuSeconds": cpu.Seconds()}, nil
	}
	return nil, errors.New("unknown impairment command")
}

// startPeer fixes the magicsock UDP port while impairment is enabled so that the Swift node can block the Go peer's
// real port for both address families and reach it only through its proxy.
func (m *impairment) startPeer(name, dir, controlURL, authKey string) (*tsnet.Server, *ipnstate.Status, error) {
	m.mu.Lock()
	enabled := m.enabled
	m.mu.Unlock()
	if !enabled {
		return startPeer(name, dir, controlURL, authKey, 0)
	}
	port, err := freeUDPPort()
	if err != nil {
		return nil, nil, err
	}
	s, st, err := startPeer(name, dir, controlURL, authKey, port)
	if err != nil {
		return nil, nil, err
	}
	if got := s.Sys().MagicSock.Get().LocalPort(); got != port {
		s.Close()
		return nil, nil, fmt.Errorf("magicsock bound UDP port %d instead of %d", got, port)
	}
	m.mu.Lock()
	if m.names == nil {
		m.names = map[uint16]string{}
	}
	m.names[port] = name
	m.mu.Unlock()
	return s, st, nil
}

func freeUDPPort() (uint16, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port), nil
}

// mapped returns the address the STUN server reports for a binding request from addr.
func (m *impairment) mapped(addr netip.AddrPort) netip.AddrPort {
	addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		return addr
	}
	mp, err := m.mappingLocked(addr)
	if err != nil {
		return addr
	}
	return proxyAddr(mp)
}

func proxyAddr(mp *natMapping) netip.AddrPort {
	return mp.proxy.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (m *impairment) nameLocked(real netip.AddrPort) string {
	if name := m.names[real.Port()]; name != "" {
		return name
	}
	return "external"
}

func (m *impairment) mappingLocked(real netip.AddrPort) (*natMapping, error) {
	if mp := m.mappings[real]; mp != nil {
		return mp, nil
	}
	if m.closed {
		return nil, net.ErrClosed
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	conn.SetReadBuffer(proxySocketBuffer)
	conn.SetWriteBuffer(proxySocketBuffer)
	mp := &natMapping{real: real, proxy: conn}
	if m.mappings == nil {
		m.mappings = map[netip.AddrPort]*natMapping{}
	}
	m.mappings[real] = mp
	m.readers.Add(1)
	go m.forward(mp)
	return mp, nil
}

func (m *impairment) laneLocked(to netip.AddrPort) *lane {
	if l := m.lanes[to]; l != nil {
		return l
	}
	name := m.nameLocked(to)
	l := &lane{name: name, rng: laneSeed(m.seed, name), queue: make(chan delayedPacket, laneQueuePackets)}
	if m.lanes == nil {
		m.lanes = map[netip.AddrPort]*lane{}
	}
	m.lanes[to] = l
	m.senders.Add(1)
	go func() {
		defer m.senders.Done()
		for item := range l.queue {
			if wait := time.Until(item.at); wait > 0 {
				time.Sleep(wait)
			}
			item.via.WriteToUDPAddrPort(item.data, item.to)
		}
	}()
	return l
}

// forward relays datagrams that arrive at dst's proxy to dst's real address from the sender's own proxy.
func (m *impairment) forward(dst *natMapping) {
	defer m.readers.Done()
	buffer := make([]byte, 65535)
	for {
		count, src, err := dst.proxy.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		if src == dst.real {
			continue
		}
		packet := buffer[:count]
		isDisco := bytes.HasPrefix(packet, []byte(disco.Magic))
		m.mu.Lock()
		from, err := m.mappingLocked(src)
		if err != nil {
			m.mu.Unlock()
			continue
		}
		l := m.laneLocked(dst.real)
		l.packets++
		l.bytes += uint64(count)
		if isDisco {
			l.disco++
		}
		drop := !isDisco && m.loss > 0 && l.next() < m.loss
		if drop {
			l.lost++
		}
		delay := m.delay
		m.mu.Unlock()
		if drop {
			continue
		}
		if delay == 0 {
			from.proxy.WriteToUDPAddrPort(packet, dst.real)
			continue
		}
		select {
		case l.queue <- delayedPacket{at: time.Now().Add(delay), via: from.proxy, to: dst.real, data: bytes.Clone(packet)}:
		default:
			m.mu.Lock()
			l.overflow++
			m.mu.Unlock()
		}
	}
}

// next returns a uniform value in [0, 1) from SplitMix64.
func (l *lane) next() float64 {
	l.rng += 0x9e3779b97f4a7c15
	z := l.rng
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	z ^= z >> 31
	return float64(z>>11) / (1 << 53)
}

func laneSeed(seed uint64, name string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(name))
	return seed ^ h.Sum64()
}

func (m *impairment) close() {
	m.mu.Lock()
	m.closed = true
	for _, mp := range m.mappings {
		mp.proxy.Close()
	}
	m.mu.Unlock()
	m.readers.Wait()
	m.mu.Lock()
	for _, l := range m.lanes {
		close(l.queue)
	}
	m.mu.Unlock()
	m.senders.Wait()
}
