// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import "testing"

// Both directions of a flow must land on the same shard: the server answers
// on the stream the client sent on.
func TestFlowKeySymmetric(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		proto byte
	}{
		{"tcp", protocolTCP},
		{"udp", protocolUDP},
		{"icmp", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out := frameOf(ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: tc.proto, sport: 51000, dport: 443}.bytes())
			back := frameOf(ipv4{src: "93.184.216.34", dst: "10.0.0.2", proto: tc.proto, sport: 443, dport: 51000}.bytes())

			if out.flowKey() != back.flowKey() {
				t.Fatalf("flow key differs by direction: %#x vs %#x", out.flowKey(), back.flowKey())
			}

			for n := 2; n <= 16; n++ {
				if out.shard(n) != back.shard(n) {
					t.Fatalf("shard(%d) differs by direction: %d vs %d", n, out.shard(n), back.shard(n))
				}
			}
		})
	}
}

// The key is part of the client/server contract. If this value changes, old
// and new peers stop agreeing on which stream a flow uses.
func TestFlowKeyGolden(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		pkt  ipv4
		want uint32
	}{
		{"tcp", ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: protocolTCP, sport: 51000, dport: 443}, 0x5723a3a8},
		{"udp", ipv4{src: "10.0.0.2", dst: "1.1.1.1", proto: protocolUDP, sport: 40000, dport: 53}, 0x77eeab59},
		{"icmp", ipv4{src: "10.0.0.2", dst: "8.8.8.8", proto: 1}, 0x5886ff0e},
	} {
		if got := frameOf(tc.pkt.bytes()).flowKey(); got != tc.want {
			t.Errorf("%s: flow key %#x, want %#x", tc.name, got, tc.want)
		}
	}
}

func TestFlowKeyPorts(t *testing.T) {
	t.Parallel()

	base := ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: protocolTCP, sport: 51000, dport: 443}
	baseKey := frameOf(base.bytes()).flowKey()

	t.Run("tcp and udp flows differ by port", func(t *testing.T) {
		for _, proto := range []byte{protocolTCP, protocolUDP} {
			a, b := base, base
			a.proto, b.proto = proto, proto
			b.sport = 51001

			if frameOf(a.bytes()).flowKey() == frameOf(b.bytes()).flowKey() {
				t.Errorf("proto %d: flows on different ports share a key", proto)
			}
		}
	})

	t.Run("other protocols ignore the bytes after the header", func(t *testing.T) {
		a, b := base, base
		a.proto, b.proto = 1, 1
		b.sport, b.dport = 7, 9

		if frameOf(a.bytes()).flowKey() != frameOf(b.bytes()).flowKey() {
			t.Error("ICMP key depends on bytes after the IP header")
		}
	})

	t.Run("ports are found after IP options", func(t *testing.T) {
		withOptions := base
		withOptions.options = 8

		if got := frameOf(withOptions.bytes()).flowKey(); got != baseKey {
			t.Errorf("key with IP options %#x, want %#x", got, baseKey)
		}
	})

	t.Run("payload does not matter", func(t *testing.T) {
		withPayload := base
		withPayload.payload = []byte("some application data")

		if got := frameOf(withPayload.bytes()).flowKey(); got != baseKey {
			t.Errorf("key with payload %#x, want %#x", got, baseKey)
		}
	})
}

func TestFlowKeyBounds(t *testing.T) {
	t.Parallel()

	t.Run("20-byte packet ignores residual pool bytes past f.n", func(t *testing.T) {
		t.Parallel()

		for _, proto := range []byte{protocolTCP, protocolUDP} {
			hdr := ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: proto}.bytes()[:ipv4MinHeaderLen]

			f1 := &Frame{b: make([]byte, 1500), n: len(hdr)}
			f2 := &Frame{b: make([]byte, 1500), n: len(hdr)}
			copy(f1.b, hdr)
			copy(f2.b, hdr)
			copy(f1.b[20:24], []byte{0x11, 0x22, 0x33, 0x44})
			copy(f2.b[20:24], []byte{0xaa, 0xbb, 0xcc, 0xdd})

			if k1, k2 := f1.flowKey(), f2.flowKey(); k1 != k2 {
				t.Errorf("proto %d: 20-byte pooled frames produced different keys: %#x vs %#x", proto, k1, k2)
			}
		}
	})

	t.Run("24-byte packet still hashes ports", func(t *testing.T) {
		t.Parallel()

		a := ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: protocolTCP, sport: 51000, dport: 443}.bytes()
		b := ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: protocolTCP, sport: 51001, dport: 443}.bytes()
		if len(a) != 24 || len(b) != 24 {
			t.Fatalf("expected 24-byte packets, got %d and %d", len(a), len(b))
		}

		if frameOf(a).flowKey() == frameOf(b).flowKey() {
			t.Error("24-byte packets with different ports produced the same flow key")
		}
	})

	t.Run("packets shorter than IPv4 header return zero", func(t *testing.T) {
		t.Parallel()

		pkt := ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: protocolTCP, sport: 51000, dport: 443}.bytes()
		for _, n := range []int{0, 1, ipv4MinHeaderLen - 1} {
			f := &Frame{b: make([]byte, 1500), n: n}
			copy(f.b, pkt)

			if got := f.flowKey(); got != 0 {
				t.Errorf("len %d: flowKey() = %#x, want 0", n, got)
			}
		}
	})
}

func TestShard(t *testing.T) {
	t.Parallel()

	f := frameOf(ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: protocolTCP, sport: 51000, dport: 443}.bytes())

	for _, n := range []int{-1, 0, 1} {
		if got := f.shard(n); got != 0 {
			t.Errorf("shard(%d) = %d, want 0", n, got)
		}
	}

	// Many flows must use every shard, and none of them far more than its share.
	const (
		shards = 4
		flows  = 4000
	)

	var counts [shards]int

	// Many connections to one server: only the client port changes.
	for i := range flows {
		p := ipv4{src: "10.0.0.2", dst: "93.184.216.34", proto: protocolTCP, sport: uint16(20000 + i), dport: 443}

		s := frameOf(p.bytes()).shard(shards)
		if s < 0 || s >= shards {
			t.Fatalf("shard(%d) = %d, out of range", shards, s)
		}

		counts[s]++
	}

	for s, c := range counts {
		if c < flows/shards/2 || c > flows/shards*2 {
			t.Errorf("shard %d got %d of %d flows; counts %v", s, c, flows, counts)
		}
	}
}
