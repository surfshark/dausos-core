// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"sync"
	"sync/atomic"

	"github.com/surfshark/dausos-core/log"
)

// tunHandle carries the TUN name and file descriptor for the default device.
type tunHandle struct {
	IfName string
	FD     int
}

// NewTunHandle returns the TUN handle accepted by the default device.
func NewTunHandle(ifName string, fd int) TunHandle {
	return &tunHandle{
		IfName: ifName,
		FD:     fd,
	}
}

type TUN interface {
	Close() error
	Read(b []byte) (int, error)
	Write(b []byte) (int, error)
	StopReading(err error) bool
}

type Tunnel struct {
	tun atomic.Pointer[TUN]

	fp    *ChanPool
	readC []chan *Frame

	interceptor *atomic.Pointer[Interceptor]

	doneC     chan struct{}
	closeOnce sync.Once
}

func newTunnel(
	handle *tunHandle, addrCIDR string, mtu int, fp *ChanPool,
	readC []chan *Frame, interceptor *atomic.Pointer[Interceptor],
) (*Tunnel, error) {
	nativeTun, err := newNativeTunnel(handle, addrCIDR, mtu)
	if err != nil {
		return nil, err
	}

	t := &Tunnel{
		fp:          fp,
		readC:       readC,
		interceptor: interceptor,
		doneC:       make(chan struct{}),
	}

	t.tun.Store(new(TUN(nativeTun)))

	return t, nil
}

func (t *Tunnel) StartReading(n int) {
	tun := *t.tun.Load()

	for range n {
		go func() {
			var err error
			for {
				f := t.fp.Get()

				f.n, err = tun.Read(f.b)
				if err != nil {
					t.fp.Put(f)

					select {
					case <-t.doneC:
						log.Debug("Stopped TUN reader (reason - closed)")
						return
					default:
					}

					if tun.StopReading(err) {
						log.Debug("Stopping TUN reader (reason - external) error: " + err.Error())
						return
					}

					continue
				}

				if p := t.interceptor.Load(); p != nil && (*p).Handle(f) {
					continue
				}

				select {
				case <-t.doneC:
					log.Debug("Stopped TUN reader")
					t.fp.Put(f)

					return
				case t.readC[f.shard(len(t.readC))] <- f:
				}
			}
		}()
	}
}

func (t *Tunnel) StopReading(err error) bool {
	return (*t.tun.Load()).StopReading(err)
}

func (t *Tunnel) Read(b []byte) (int, error) {
	return (*t.tun.Load()).Read(b)
}

func (t *Tunnel) Write(b []byte) (int, error) {
	return (*t.tun.Load()).Write(b)
}

func (t *Tunnel) Release(p Packet) {
	t.fp.Put(p.(*Frame))
}

func (t *Tunnel) Reinject(p Packet) {
	f := p.(*Frame)

	select {
	case <-t.doneC:
		t.fp.Put(f)
	case t.readC[f.shard(len(t.readC))] <- f:
	}
}

func (t *Tunnel) Reconfigure(handle *tunHandle, addrCIDR string, mtu int) error {
	nativeTun, err := newNativeTunnel(handle, addrCIDR, mtu)
	if err != nil {
		return err
	}

	old := t.tun.Swap(new(TUN(nativeTun)))

	_ = (*old).Close()

	return nil
}

func (t *Tunnel) Close() error {
	var err error

	t.closeOnce.Do(func() {
		close(t.doneC)
		err = (*t.tun.Load()).Close()
	})

	return err
}
