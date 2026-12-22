// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build !windows

package core

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"

	"github.com/surfshark/dausos-core/log"
	"github.com/surfshark/dausos-crypto/encryption"
)

// userspaceDevice is the Go data path.
//
// Dausos supports both multiple tunnels for a single session and
// multiple transport sockets for traffic traversal.
type userspaceDevice struct {
	server bool

	tunReadC  []chan *Frame
	connReadC []chan *Frame

	sendEncryption      *encryption.Send
	recvEncryption      *encryption.Receive
	tunnels             []*Tunnel
	connections         []Conn
	decryptTransporters []*TransporterDecrypt
	encryptTransporters []*TransporterEncrypt
	keepalive           *keepalive
	secretHash          [sha256.Size]byte

	framePool *ChanPool

	interceptor    atomic.Pointer[Interceptor]
	interceptorMux sync.Mutex

	connReadersCount int
	tunReadersCount  int

	state deviceState

	mux sync.Mutex
}

func newUserspaceDevice(
	tunConf *DeviceTUNConfig,
	connConfig *connConfig,
	encryptionConf *DeviceEncryptionConfig,
	server bool,
) (Device, error) {
	dev := &userspaceDevice{
		server:              server,
		tunnels:             make([]*Tunnel, 0),
		connections:         make([]Conn, 0),
		decryptTransporters: make([]*TransporterDecrypt, 0),
		encryptTransporters: make([]*TransporterEncrypt, 0),
		framePool:           NewChanPool(1024, 1500),
	}

	filter, err := dev.newPacketFilter(connConfig)
	if err != nil {
		return nil, err
	}

	dev.createChannels(tunConf, connConfig, encryptionConf)

	// create encryption for device
	if err := dev.createEncryption(encryptionConf); err != nil {
		return nil, err
	}

	dev.secretHash = sha256.Sum256(encryptionConf.Secret)

	// create multiple tunnels (one tunnel different FDs)
	if err := dev.createTunnels(tunConf); err != nil {
		return nil, err
	}

	// create multiple connections (different UDP ports)
	if err := dev.createConnections(connConfig); err != nil {
		dev.closeTunnels()

		return nil, err
	}

	dev.createTransporters(tunConf.MTU, filter)

	if !server {
		dev.keepalive = newKeepalive(dev.connections, dev.sendEncryption, connConfig.KeepaliveSeconds)
	}

	log.Debug(fmt.Sprintf("TUNs: %d", len(dev.tunnels)))
	log.Debug(fmt.Sprintf("Conns: %d", len(dev.connections)))
	log.Debug(fmt.Sprintf("Decrypt: %d", len(dev.decryptTransporters)))
	log.Debug(fmt.Sprintf("Encrypt: %d", len(dev.encryptTransporters)))

	return dev, nil
}

func (d *userspaceDevice) Start() error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state == deviceStopped {
		return errors.New("device is stopped")
	}

	if d.state == deviceStarted {
		return nil
	}

	for _, tun := range d.tunnels {
		tun.StartReading(d.tunReadersCount)
	}

	for _, conn := range d.connections {
		conn.StartReading(d.connReadersCount)
	}

	for _, t := range d.decryptTransporters {
		t.Work()
	}

	for _, t := range d.encryptTransporters {
		t.Work()
	}

	d.keepalive.Work()
	d.keepalive.Fire()

	d.state = deviceStarted

	return nil
}

func (d *userspaceDevice) UpdateConn(c *DeviceDynamicConnConfig) error {
	if c == nil {
		return errors.New("connection config is required")
	}

	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state != deviceStarted {
		return errors.New("device is not started or stopped")
	}

	if len(c.Ports) != 0 && len(c.Ports) != len(d.connections) {
		return fmt.Errorf(
			"invalid port count %d; expected 0 / %d",
			len(c.Ports),
			len(d.connections),
		)
	}

	for i, conn := range d.connections {
		var addrStr string

		if c.ServerAddr != "" && len(c.Ports) != 0 {
			addr, err := d.getUDPAddr(c.ServerAddr, c.Ports[i])
			if err != nil {
				return fmt.Errorf("server address: %w", err)
			}

			addrStr = addr.String()
		}

		if err := conn.Reconnect(addrStr); err != nil {
			return fmt.Errorf("reconnect: %w", err)
		}

		conn.StartReading(d.connReadersCount)
	}

	d.keepalive.Fire()

	return nil
}

func (d *userspaceDevice) UpdateEncryption(c *DeviceEncryptionConfig) error {
	if c == nil {
		return errors.New("encryption config is required")
	}

	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state != deviceStarted {
		return errors.New("device is not started or stopped")
	}

	if err := c.Validate(); err != nil {
		return err
	}

	hash := sha256.Sum256(c.Secret)
	if hash == d.secretHash {
		return errors.New("secret is already installed")
	}

	if err := d.createEncryption(c); err != nil {
		return err
	}

	d.secretHash = hash

	for _, t := range d.encryptTransporters {
		t.Reconfigure(d.sendEncryption)
	}

	for _, t := range d.decryptTransporters {
		t.Reconfigure(d.recvEncryption)
	}

	d.keepalive.Reconfigure(d.sendEncryption)

	return nil
}

func (d *userspaceDevice) UpdateTun(c *DeviceTUNConfig) error {
	if c == nil {
		return errors.New("tun config is required")
	}

	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state != deviceStarted {
		return errors.New("device is not started or stopped")
	}

	if err := c.Validate(); err != nil {
		return err
	}

	handle, ok := c.TunHandle.(*tunHandle)
	if !ok || handle == nil {
		return errors.New("invalid tun handle")
	}

	if c.Count != len(d.tunnels) {
		return fmt.Errorf("invalid tun count %d; expected %d", c.Count, len(d.tunnels))
	}

	for _, t := range d.tunnels {
		if err := t.Reconfigure(handle, c.AddrCIDR, c.MTU); err != nil {
			return err
		}

		t.StartReading(d.tunReadersCount)
	}

	return nil
}

func (d *userspaceDevice) Stop() error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state == deviceStopped {
		return nil
	}

	d.state = deviceStopped

	_ = d.RemoveInterceptor()

	for _, t := range d.tunnels {
		_ = t.Close()
	}

	d.keepalive.Close()

	for _, conn := range d.connections {
		_ = conn.Close()
	}

	for _, t := range d.decryptTransporters {
		t.Close()
	}

	for _, t := range d.encryptTransporters {
		t.Close()
	}

	return nil
}

// SetInterceptor installs the packet interceptor used for every TUN read.
func (d *userspaceDevice) SetInterceptor(i Interceptor) error {
	if i == nil {
		return errors.New("interceptor is nil")
	}

	d.interceptorMux.Lock()
	defer d.interceptorMux.Unlock()

	if d.interceptor.Load() != nil {
		return errors.New("interceptor already set")
	}

	// Interceptor is attached to every tunnel (reads come from all of them),
	// but it always writes back via tunnels[0]. Safe because all tunnels share
	// the same framePool and tunReadC, so Release/Reinject are tunnel-agnostic.
	if err := i.Init(d.tunnels[0]); err != nil {
		return err
	}

	d.interceptor.Store(&i)

	return nil
}

// RemoveInterceptor detaches the running interceptor and closes it.
func (d *userspaceDevice) RemoveInterceptor() error {
	d.interceptorMux.Lock()
	defer d.interceptorMux.Unlock()

	running := d.interceptor.Swap(nil)
	if running == nil {
		return errors.New("interceptor already removed")
	}

	return (*running).Close()
}

// Stats sums the counters of every transporter. Transporters are created once
// and kept across UpdateConn and UpdateEncryption, so the counters survive a
// reconnect and a rekey, and stay readable after Stop.
func (d *userspaceDevice) Stats() (Stats, error) {
	var s Stats

	for _, t := range d.encryptTransporters {
		s.TxBytes += t.tx.Load()
	}

	for _, t := range d.decryptTransporters {
		s.RxBytes += t.rx.Load()
	}

	return s, nil
}

func (d *userspaceDevice) newPacketFilter(c *connConfig) (packetFilter, error) {
	if !d.server {
		return packetFilter{}, nil
	}

	return newSourcePacketFilter(c.ClientAddrCIDR)
}

func (d *userspaceDevice) createChannels(
	tunConf *DeviceTUNConfig,
	connConfig *connConfig,
	encryptionConf *DeviceEncryptionConfig,
) {
	encryptShards := len(connConfig.Ports) * encryptionConf.EncryptTransporterCount

	d.tunReadC = make([]chan *Frame, encryptShards)
	for i := range d.tunReadC {
		d.tunReadC[i] = make(chan *Frame, d.shardCapacity(tunConf.ReadCSize, encryptShards))
	}

	d.connReadC = make([]chan *Frame, len(connConfig.Ports))
	for i := range d.connReadC {
		d.connReadC[i] = make(chan *Frame, d.shardCapacity(connConfig.ReadCSize, len(d.connReadC)))
	}
}

func (d *userspaceDevice) shardCapacity(total, shards int) int {
	if c := total / shards; c > 0 {
		return c
	}

	return 1
}

func (d *userspaceDevice) createTransporters(tunMTU int, filter packetFilter) {
	for i := range d.tunReadC {
		d.encryptTransporters = append(
			d.encryptTransporters,
			newTransporterEncrypt(
				d.framePool,
				d.tunReadC[i],
				d.connections[i%len(d.connections)],
				d.sendEncryption,
				tunMTU,
			),
		)
	}

	for i := range d.connReadC {
		d.decryptTransporters = append(
			d.decryptTransporters,
			newTransporterDecrypt(
				d.framePool,
				d.tunnels[i%len(d.tunnels)],
				d.connections,
				d.connReadC[i],
				d.recvEncryption,
				filter,
			),
		)
	}
}

func (d *userspaceDevice) createEncryption(c *DeviceEncryptionConfig) error {
	sendEnc, err := encryption.NewSend(c.Algorithm, d.server, c.Secret)
	if err != nil {
		return fmt.Errorf("send encryption: %w", err)
	}

	recvEnc, err := encryption.NewReceive(c.Algorithm, d.server, c.Secret)
	if err != nil {
		return fmt.Errorf("recv encryption: %w", err)
	}

	d.sendEncryption = sendEnc
	d.recvEncryption = recvEnc

	return nil
}

func (d *userspaceDevice) createTunnels(c *DeviceTUNConfig) error {
	handle, ok := c.TunHandle.(*tunHandle)
	if !ok || handle == nil {
		return errors.New("invalid tun handle")
	}

	for range c.Count {
		t, err := newTunnel(handle, c.AddrCIDR, c.MTU, d.framePool, d.tunReadC, &d.interceptor)
		if err != nil {
			d.closeTunnels()

			return err
		}

		d.tunnels = append(d.tunnels, t)
	}

	d.tunReadersCount = c.ReaderCount

	return nil
}

func (d *userspaceDevice) createConnections(c *connConfig) error {
	for i, port := range c.Ports {
		conn, err := d.newConn(c.ListenAddr, c.ServerAddr, c.BindIfName, port, i, c.CallbackFn)
		if err != nil {
			d.closeConnections()

			return err
		}

		d.connections = append(d.connections, conn)
	}

	d.connReadersCount = c.ReaderCount

	return nil
}

func (d *userspaceDevice) newConn(
	listenIP, serverIP, bindIfName string,
	port uint32,
	idx int,
	cb func(fd int) bool,
) (Conn, error) {
	if port == 0 {
		return nil, errors.New("invalid port")
	}

	if listenIP != "" {
		listenAddr, err := d.getUDPAddr(listenIP, port)
		if err != nil {
			return nil, fmt.Errorf("listen address: %w", err)
		}

		log.Debug(fmt.Sprintf("Listening for UDP on %s...", listenAddr))

		return newConnServer(d.framePool, listenAddr, idx, bindIfName, d.connReadC[idx])
	}

	if serverIP != "" {
		serverAddr, err := d.getUDPAddr(serverIP, port)
		if err != nil {
			return nil, fmt.Errorf("server address: %w", err)
		}

		log.Debug(fmt.Sprintf("Dialing to UDP %s...", serverAddr))

		return newClientConn(serverAddr, cb, d.framePool, d.connReadC[idx])
	}

	return nil, errors.New("ListenAddr or ServerAddr is required")
}

func (d *userspaceDevice) getUDPAddr(ip string, port uint32) (*net.UDPAddr, error) {
	ipp := net.ParseIP(ip)
	if ipp == nil {
		return nil, fmt.Errorf("%q is not an IP address", ip)
	}

	return &net.UDPAddr{
		IP:   ipp,
		Port: int(port),
	}, nil
}

func (d *userspaceDevice) closeTunnels() {
	for _, t := range d.tunnels {
		_ = t.Close()
	}

	d.tunnels = nil
}

func (d *userspaceDevice) closeConnections() {
	for _, conn := range d.connections {
		_ = conn.Close()
	}

	d.connections = nil
}
