//go:build !linux

package main

import (
	"context"
	"errors"
	"net"
)

func listenVIPGateway(_ context.Context, _ string) (net.Listener, error) {
	return nil, errors.New("VIP gateway requires Linux IPv4 IP_FREEBIND support")
}
