package main

import (
	"context"
	"net"
	"syscall"
)

func listenVIPGateway(ctx context.Context, address string) (net.Listener, error) {
	config := net.ListenConfig{
		Control: func(_, _ string, connection syscall.RawConn) error {
			var result error
			if err := connection.Control(func(fd uintptr) {
				result = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_FREEBIND, 1)
			}); err != nil {
				return err
			}
			return result
		},
	}
	return config.Listen(ctx, "tcp4", address)
}
