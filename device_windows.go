// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

//go:build windows

package core

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/surfshark/dausos-core/kernel"
	"github.com/surfshark/dausos-crypto/encryption"
)

// windowsDevice is a session carried by dausos.sys. The caller owns the
// adapter: Create, Release, driver install, and the log handle stay outside.
type windowsDevice struct {
	tunnel     *kernel.Tunnel
	portCount  int
	state      deviceState
	secretHash [sha256.Size]byte
	mux        sync.Mutex
}

// newDevice builds a session carried by dausos.sys.
// DeviceTUNConfig.TunHandle must come from NewTunHandle.
func newDevice(
	tun *DeviceTUNConfig,
	conn *connConfig,
	enc *DeviceEncryptionConfig,
	server bool,
) (Device, error) {
	if server {
		return nil, errors.New("server mode not supported for this OS")
	}

	handle, ok := tun.TunHandle.(*tunHandle)
	if !ok || handle == nil || handle.tunnel == nil {
		return nil, errors.New("missing tunnel")
	}

	if enc.Algorithm != encryption.AlgorithmAES256GCM {
		return nil, fmt.Errorf("kernel driver requires AES-256-GCM, got algorithm %d", enc.Algorithm)
	}

	config := &kernel.TunnelConfig{
		Apply:            kernel.ApplyKey | kernel.ApplyServer | kernel.ApplyPorts | kernel.ApplyKeepalive,
		KeepaliveSeconds: uint32(conn.KeepaliveSeconds),
	}

	defer func(config *kernel.TunnelConfig) {
		clear(config.TxKey[:])
		clear(config.RxKey[:])
	}(config)

	if err := setWindowsKeys(config, enc); err != nil {
		return nil, err
	}

	device := &windowsDevice{tunnel: handle.tunnel, portCount: len(conn.Ports)}

	if err := device.setWindowsServer(config, conn.ServerAddr); err != nil {
		return nil, err
	}

	if err := device.setWindowsPorts(config, conn.Ports); err != nil {
		return nil, err
	}

	if err := handle.tunnel.Configure(config); err != nil {
		return nil, fmt.Errorf("configure tunnel: %w", err)
	}

	device.secretHash = sha256.Sum256(enc.Secret)

	return device, nil
}

func (d *windowsDevice) Start() error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state == deviceStopped {
		return errors.New("device is stopped")
	}

	if d.state == deviceStarted {
		return nil
	}

	if err := d.tunnel.Activate(true); err != nil {
		return err
	}

	d.state = deviceStarted

	return nil
}

func (d *windowsDevice) Stop() error {
	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state != deviceStarted {
		return nil
	}

	if err := d.tunnel.Activate(false); err != nil {
		return err
	}

	d.state = deviceStopped

	return nil
}

func (d *windowsDevice) UpdateConn(update *DeviceDynamicConnConfig) error {
	if update == nil {
		return errors.New("connection config is required")
	}

	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state != deviceStarted {
		return errors.New("device is not started or stopped")
	}

	if len(update.Ports) != 0 && len(update.Ports) != d.portCount {
		return fmt.Errorf(
			"invalid port count %d; expected 0 / %d",
			len(update.Ports),
			d.portCount,
		)
	}

	config := &kernel.TunnelConfig{}

	if update.ServerAddr == "" || len(update.Ports) == 0 {
		status, err := d.tunnel.Status()
		if err != nil {
			return err
		}

		config.Apply = kernel.ApplyServer | kernel.ApplyPorts
		config.Server = status.Server
		config.PortCount = status.PortCount
		config.Ports = status.Ports

		return d.tunnel.Configure(config)
	}

	config.Apply = kernel.ApplyServer | kernel.ApplyPorts

	if err := d.setWindowsServer(config, update.ServerAddr); err != nil {
		return err
	}

	if err := d.setWindowsPorts(config, update.Ports); err != nil {
		return err
	}

	return d.tunnel.Configure(config)
}

func (d *windowsDevice) UpdateEncryption(update *DeviceEncryptionConfig) error {
	if update == nil {
		return errors.New("encryption config is required")
	}

	d.mux.Lock()
	defer d.mux.Unlock()

	if d.state != deviceStarted {
		return errors.New("device is not started or stopped")
	}

	if err := update.Validate(); err != nil {
		return err
	}

	if update.Algorithm != encryption.AlgorithmAES256GCM {
		return fmt.Errorf("kernel driver requires AES-256-GCM, got algorithm %d", update.Algorithm)
	}

	hash := sha256.Sum256(update.Secret)
	if hash == d.secretHash {
		return errors.New("secret is already installed")
	}

	config := &kernel.TunnelConfig{Apply: kernel.ApplyKey}

	defer func(config *kernel.TunnelConfig) {
		clear(config.TxKey[:])
		clear(config.RxKey[:])
	}(config)

	if err := setWindowsKeys(config, update); err != nil {
		return err
	}

	if err := d.tunnel.Configure(config); err != nil {
		return err
	}

	d.secretHash = hash

	return nil
}

func (d *windowsDevice) UpdateTun(_ *DeviceTUNConfig) error {
	return errors.New("tunnel update not supported on kernel datapath")
}

func (d *windowsDevice) SetInterceptor(_ Interceptor) error {
	return errors.New("interceptor not supported on kernel datapath")
}

func (d *windowsDevice) RemoveInterceptor() error {
	return errors.New("interceptor not supported on kernel datapath")
}

// Stats reads the driver counters. The driver counts both directions as wire
// payload (nonce, ciphertext and tag), the same as the userspace datapath.
func (d *windowsDevice) Stats() (Stats, error) {
	status, err := d.tunnel.Status()
	if err != nil {
		return Stats{}, err
	}

	return Stats{
		TxBytes: status.Counters.SentBytes,
		RxBytes: status.Counters.ReceivedBytes,
	}, nil
}

func setWindowsKeys(config *kernel.TunnelConfig, enc *DeviceEncryptionConfig) error {
	tx, err := encryption.DirectionKey(enc.Secret, enc.Algorithm, true)
	if err != nil {
		return fmt.Errorf("client to server key: %w", err)
	}
	defer clear(tx)

	rx, err := encryption.DirectionKey(enc.Secret, enc.Algorithm, false)
	if err != nil {
		return fmt.Errorf("server to client key: %w", err)
	}
	defer clear(rx)

	if len(tx) != kernel.KeyBytes || len(rx) != kernel.KeyBytes {
		return fmt.Errorf("kernel driver requires %d-byte keys, got %d", kernel.KeyBytes, len(tx))
	}

	copy(config.TxKey[:], tx)
	copy(config.RxKey[:], rx)

	return nil
}

func (d *windowsDevice) setWindowsServer(config *kernel.TunnelConfig, server string) error {
	ip := net.ParseIP(server)
	if ip == nil {
		return fmt.Errorf("invalid server address %q", server)
	}

	config.Server.Set(ip)

	return nil
}

func (d *windowsDevice) setWindowsPorts(config *kernel.TunnelConfig, ports []uint32) error {
	if len(ports) > kernel.PortSlots {
		return fmt.Errorf("too many ports: %d > %d", len(ports), kernel.PortSlots)
	}

	config.PortCount = uint32(len(ports))

	for i, port := range ports {
		if port == 0 || port > 65535 {
			return fmt.Errorf("invalid port %d", port)
		}

		config.Ports[i] = uint16(port)
	}

	return nil
}
