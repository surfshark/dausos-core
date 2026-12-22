// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Netflow UAB (Surfshark)

package core

import "errors"

// Device is the tunnel data path.
type Device interface {
	Start() error
	Stop() error
	UpdateConn(*DeviceDynamicConnConfig) error
	UpdateEncryption(*DeviceEncryptionConfig) error
	UpdateTun(*DeviceTUNConfig) error
	SetInterceptor(Interceptor) error
	RemoveInterceptor() error
	Stats() (Stats, error)
}

type deviceState uint8

const (
	deviceCreated deviceState = iota
	deviceStarted
	deviceStopped
)

// NewClientDevice validates the session config and builds a client data path.
func NewClientDevice(
	tun *DeviceTUNConfig,
	conn *ClientConnConfig,
	enc *DeviceEncryptionConfig,
) (Device, error) {
	if tun == nil || conn == nil || enc == nil {
		return nil, errors.New("some parameters are not provided")
	}

	if err := validateConfigs(tun, conn, enc); err != nil {
		return nil, err
	}

	return newDevice(tun, &connConfig{
		CallbackFn:              conn.CallbackFn,
		ReadCSize:               conn.ReadCSize,
		ReaderCount:             conn.ReaderCount,
		KeepaliveSeconds:        conn.KeepaliveSeconds,
		DeviceDynamicConnConfig: conn.DeviceDynamicConnConfig,
	}, enc, false)
}

// NewServerDevice validates the session config and builds a server data path.
func NewServerDevice(
	tun *DeviceTUNConfig,
	conn *ServerConnConfig,
	enc *DeviceEncryptionConfig,
) (Device, error) {
	if tun == nil || conn == nil || enc == nil {
		return nil, errors.New("some parameters are not provided")
	}

	if err := validateConfigs(tun, conn, enc); err != nil {
		return nil, err
	}

	return newDevice(tun, &connConfig{
		ListenAddr:     conn.ListenAddr,
		ClientAddrCIDR: conn.ClientAddrCIDR,
		BindIfName:     conn.BindIfName,
		ReadCSize:      conn.ReadCSize,
		ReaderCount:    conn.ReaderCount,
		DeviceDynamicConnConfig: DeviceDynamicConnConfig{
			Ports: conn.Ports,
		},
	}, enc, true)
}
