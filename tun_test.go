// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"bytes"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

// newTestTunnel returns a Tunnel over a fake TUN, not yet reading.
func newTestTunnel(t *testing.T, shards, shardCap, poolCap int) (*Tunnel, *fakeTUN) {
	t.Helper()

	fake := newFakeTUN()

	readC := make([]chan *Frame, shards)
	for i := range readC {
		readC[i] = make(chan *Frame, shardCap)
	}

	tun := &Tunnel{
		fp:          NewChanPool(poolCap, 1500),
		readC:       readC,
		interceptor: &atomic.Pointer[Interceptor]{},
		doneC:       make(chan struct{}),
	}

	tun.tun.Store(new(TUN(fake)))

	t.Cleanup(func() { _ = tun.Close() })

	return tun, fake
}

// newTestDevice returns a device with one tunnel and nothing else: enough for
// the interceptor methods, which only touch the tunnels.
func newTestDevice(t *testing.T) (*userspaceDevice, *Tunnel, *fakeTUN) {
	t.Helper()

	tun, fake := newTestTunnel(t, 1, 16, 4)

	dev := &userspaceDevice{tunnels: []*Tunnel{tun}}
	tun.interceptor = &dev.interceptor

	return dev, tun, fake
}

// testInterceptor records what core does with it. take decides which packets it keeps.
type testInterceptor struct {
	take    func(packet []byte) bool
	initErr error

	mux    sync.Mutex
	sink   PacketSink
	inits  int
	closes int

	taken chan Packet
	seen  chan []byte
}

func newTestInterceptor(take func(packet []byte) bool) *testInterceptor {
	return &testInterceptor{
		take:  take,
		taken: make(chan Packet, 16),
		seen:  make(chan []byte, 16),
	}
}

func (i *testInterceptor) Init(sink PacketSink) error {
	i.mux.Lock()
	defer i.mux.Unlock()

	i.inits++
	i.sink = sink

	return i.initErr
}

func (i *testInterceptor) Handle(p Packet) bool {
	i.seen <- bytes.Clone(p.Bytes())

	if i.take != nil && i.take(p.Bytes()) {
		i.taken <- p

		return true
	}

	return false
}

func (i *testInterceptor) Close() error {
	i.mux.Lock()
	defer i.mux.Unlock()

	i.closes++

	return nil
}

func (i *testInterceptor) counts() (inits, closes int) {
	i.mux.Lock()
	defer i.mux.Unlock()

	return i.inits, i.closes
}

func (i *testInterceptor) nextTaken(t *testing.T) Packet {
	t.Helper()

	select {
	case p := <-i.taken:
		return p
	default:
		t.Fatal("interceptor has not taken a packet")

		return nil
	}
}

var (
	dnsPacket = ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53, payload: []byte("query")}.bytes()
	webPacket = ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: protocolTCP, sport: 51000, dport: 443, payload: []byte("hello")}.bytes()
)

func isDNS(packet []byte) bool {
	return bytes.Equal(packet, dnsPacket)
}

// Packets read from the TUN go to the encrypt shard of their flow.
func TestTunnelReaderShards(t *testing.T) {
	t.Parallel()

	const shards = 4

	tun, fake := newTestTunnel(t, shards, 16, 4)
	tun.StartReading(2)

	sent := make(map[int]int)

	for sport := uint16(40000); sport < 40032; sport++ {
		packet := ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: sport, dport: 53}.bytes()
		shard := frameOf(packet).shard(shards)

		fake.in <- packet

		if got := nextFrame(t, tun.readC[shard]).Bytes(); !bytes.Equal(got, packet) {
			t.Fatalf("shard %d got %x, want %x", shard, got, packet)
		}

		sent[shard]++
	}

	if len(sent) != shards {
		t.Fatalf("test flows used shards %v, want all %d", sent, shards)
	}

	for i, c := range tun.readC {
		if len(c) != 0 {
			t.Errorf("shard %d holds %d unexpected frames", i, len(c))
		}
	}
}

func TestInterceptorLifecycle(t *testing.T) {
	t.Parallel()

	dev, tun, _ := newTestDevice(t)

	if err := dev.SetInterceptor(nil); err == nil {
		t.Fatal("SetInterceptor(nil) succeeded")
	}

	if err := dev.RemoveInterceptor(); err == nil {
		t.Fatal("RemoveInterceptor with none set succeeded")
	}

	failing := newTestInterceptor(nil)
	failing.initErr = errors.New("init failed")

	if err := dev.SetInterceptor(failing); !errors.Is(err, failing.initErr) {
		t.Fatalf("SetInterceptor with a failing Init returned %v, want %v", err, failing.initErr)
	}

	// A failed Init must not leave the interceptor installed.
	first := newTestInterceptor(nil)
	if err := dev.SetInterceptor(first); err != nil {
		t.Fatalf("SetInterceptor: %v", err)
	}

	if first.sink != PacketSink(tun) {
		t.Fatal("Init did not get the device's tunnel as sink")
	}

	second := newTestInterceptor(nil)
	if err := dev.SetInterceptor(second); err == nil {
		t.Fatal("second SetInterceptor succeeded")
	}

	if inits, _ := second.counts(); inits != 0 {
		t.Fatal("rejected interceptor was initialised")
	}

	if err := dev.RemoveInterceptor(); err != nil {
		t.Fatalf("RemoveInterceptor: %v", err)
	}

	if inits, closes := first.counts(); inits != 1 || closes != 1 {
		t.Fatalf("first interceptor: %d inits and %d closes, want 1 and 1", inits, closes)
	}

	if err := dev.RemoveInterceptor(); err == nil {
		t.Fatal("second RemoveInterceptor succeeded")
	}

	// Stop closes whatever is installed.
	if err := dev.SetInterceptor(second); err != nil {
		t.Fatalf("SetInterceptor after remove: %v", err)
	}

	if err := dev.Stop(); err != nil {
		t.Fatalf("Stop: %v", err)
	}

	if _, closes := second.counts(); closes != 1 {
		t.Fatalf("Stop closed the interceptor %d times, want 1", closes)
	}
}

// A packet the interceptor does not take goes on to encryption untouched; a
// packet it takes goes nowhere until the interceptor finishes it.
func TestInterceptorHandle(t *testing.T) {
	t.Parallel()

	dev, tun, fake := newTestDevice(t)
	encryptC := tun.readC[0]

	icpt := newTestInterceptor(isDNS)
	if err := dev.SetInterceptor(icpt); err != nil {
		t.Fatalf("SetInterceptor: %v", err)
	}

	tun.StartReading(1)

	// One reader handles packets in order: when the web packet comes out,
	// the DNS packet before it has been handled, and it was not forwarded.
	fake.in <- dnsPacket
	fake.in <- webPacket

	if got := nextFrame(t, encryptC).Bytes(); !bytes.Equal(got, webPacket) {
		t.Fatalf("encrypt path got %x, want the web packet", got)
	}

	for _, want := range [][]byte{dnsPacket, webPacket} {
		if got := <-icpt.seen; !bytes.Equal(got, want) {
			t.Fatalf("Handle saw %x, want %x", got, want)
		}
	}

	taken := icpt.nextTaken(t)
	if !bytes.Equal(taken.Bytes(), dnsPacket) {
		t.Fatalf("taken packet is %x, want the DNS packet", taken.Bytes())
	}

	t.Run("reinject sends the packet on", func(t *testing.T) {
		icpt.sink.Reinject(taken)

		if got := nextFrame(t, encryptC).Bytes(); !bytes.Equal(got, dnsPacket) {
			t.Fatalf("encrypt path got %x, want the DNS packet", got)
		}
	})

	t.Run("write answers on the TUN", func(t *testing.T) {
		answer := ipv4{src: "1.1.1.1", dst: "10.0.0.2", proto: protocolUDP, sport: 53, dport: 40000, payload: []byte("answer")}.bytes()

		if _, err := icpt.sink.Write(answer); err != nil {
			t.Fatalf("sink.Write: %v", err)
		}

		if got := fake.next(t); !bytes.Equal(got, answer) {
			t.Fatalf("TUN got %x, want %x", got, answer)
		}
	})

	t.Run("removed interceptor sees nothing", func(t *testing.T) {
		if err := dev.RemoveInterceptor(); err != nil {
			t.Fatalf("RemoveInterceptor: %v", err)
		}

		fake.in <- dnsPacket

		if got := nextFrame(t, encryptC).Bytes(); !bytes.Equal(got, dnsPacket) {
			t.Fatalf("encrypt path got %x, want the DNS packet", got)
		}

		if len(icpt.seen) != 0 || len(icpt.taken) != 0 {
			t.Fatal("removed interceptor still handles packets")
		}
	})
}

func TestTunnelRelease(t *testing.T) {
	t.Parallel()

	tun, _ := newTestTunnel(t, 1, 1, 1)

	f := tun.fp.Get()
	f.n = copy(f.b, dnsPacket)

	if len(tun.fp.ch) != 0 {
		t.Fatal("pool is not empty after Get")
	}

	tun.Release(f)

	if len(tun.fp.ch) != 1 {
		t.Fatal("Release did not return the frame to the pool")
	}
}

// Reinject on a closed tunnel must give the frame back instead of blocking:
// nothing reads the encrypt path any more.
func TestTunnelReinjectAfterClose(t *testing.T) {
	t.Parallel()

	tun, _ := newTestTunnel(t, 1, 1, 1)

	// Fill the encrypt path so Reinject cannot succeed by sending.
	tun.readC[0] <- frameOf(webPacket)

	f := tun.fp.Get()
	f.n = copy(f.b, dnsPacket)

	if err := tun.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := tun.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	done := make(chan struct{})

	go func() {
		tun.Reinject(f)
		close(done)
	}()

	waitFor(t, "Reinject to return", func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	})

	if len(tun.fp.ch) != 1 {
		t.Fatal("Reinject on a closed tunnel did not release the frame")
	}
}

func TestUpdateTunRefusals(t *testing.T) {
	t.Parallel()

	dev, _, old := newTestDevice(t)

	config := func() *DeviceTUNConfig {
		return &DeviceTUNConfig{
			Count:     1,
			TunHandle: NewTunHandle("test0", 3),
			AddrCIDR:  "10.0.0.2/31",
			MTU:       1400,
		}
	}

	if err := dev.UpdateTun(config()); err == nil {
		t.Error("a device that was never started took a new tunnel")
	}

	dev.state = deviceStarted

	if err := dev.UpdateTun(nil); err == nil {
		t.Error("a nil config was accepted")
	}

	for name, change := range map[string]func(c *DeviceTUNConfig){
		"no handle":              func(c *DeviceTUNConfig) { c.TunHandle = nil },
		"handle of another type": func(c *DeviceTUNConfig) { c.TunHandle = "not a handle" },
		"no address":             func(c *DeviceTUNConfig) { c.AddrCIDR = "" },
		"mtu out of range":       func(c *DeviceTUNConfig) { c.MTU = 9000 },
		"another count":          func(c *DeviceTUNConfig) { c.Count = 2 },
	} {
		c := config()
		change(c)

		if err := dev.UpdateTun(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	dev.state = deviceStopped

	if err := dev.UpdateTun(config()); err == nil {
		t.Error("a stopped device took a new tunnel")
	}

	select {
	case <-old.closed:
		t.Error("a refused update closed the tunnel in use")
	default:
	}
}
