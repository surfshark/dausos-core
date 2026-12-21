// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"encoding/binary"
	"net/netip"

	"github.com/surfshark/dausos-core/utils"
)

const (
	ipv4ProtocolOffset = 9
	ipv4DstAddrOffset  = 16
	portSize           = 2

	protocolTCP = 6
	protocolUDP = 17
)

// Frame is a pooled packet buffer holder.
type Frame struct {
	b []byte
	n int

	addr        netip.AddrPort
	recvConnIdx int
}

// Bytes returns the packet stored in f. The returned slice shares f's buffer.
func (f *Frame) Bytes() []byte {
	return f.b[:f.n]
}

type ChanPool struct {
	ch  chan *Frame
	mtu int
}

// NewChanPool pre-fills the pool with 'capacity' frames of size mtu.
func NewChanPool(capacity, mtu int) *ChanPool {
	if mtu <= 0 {
		mtu = utils.MaxMTU
	}
	p := &ChanPool{
		ch:  make(chan *Frame, capacity),
		mtu: mtu,
	}
	for i := 0; i < capacity; i++ {
		p.ch <- &Frame{b: make([]byte, mtu)}
	}

	return p
}

// Get returns a frame from the pool if available; otherwise it allocates a new one.
// Non-blocking.
func (p *ChanPool) Get() *Frame {
	select {
	case f := <-p.ch:
		return f
	default:
		return &Frame{b: make([]byte, p.mtu)}
	}
}

func (p *ChanPool) Put(f *Frame) {
	if f == nil {
		return
	}

	f.b = f.b[:p.mtu]

	select {
	case p.ch <- f:
	default:
		// Pool full: drop
	}
}

// flowKey is the same for both directions of a flow, so the server answers on
// the stream the client sent on. Client and server must compute it the same way.
func (f *Frame) flowKey() uint32 {
	p := f.b[:f.n]
	if len(p) < ipv4MinHeaderLen {
		return 0
	}

	h := binary.BigEndian.Uint32(p[ipv4SrcAddrStart:]) ^ binary.BigEndian.Uint32(p[ipv4DstAddrOffset:])

	if proto := p[ipv4ProtocolOffset]; proto == protocolTCP || proto == protocolUDP {
		if ports := int(p[0]&utils.HalfByte) << 2; ports+2*portSize <= len(p) {
			h ^= uint32(binary.BigEndian.Uint16(p[ports:]) ^ binary.BigEndian.Uint16(p[ports+portSize:]))
		}
	}

	return fmix32(h)
}

// fmix32 is the murmur3 finaliser.
func fmix32(h uint32) uint32 {
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16

	return h
}

func (f *Frame) shard(n int) int {
	if n <= 1 {
		return 0
	}

	return int(f.flowKey() % uint32(n))
}
