// Package observer monitors local VIP ownership and individual Mihomo exits.
package observer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Run starts the local observer and returns after ctx is canceled or state cannot be persisted.
func Run(ctx context.Context, configPath string) error {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	lock, err := lockDirectory(cfg.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	s, err := loadState(cfg)
	if err != nil {
		return err
	}
	controller := mihomoClient{cfg.MihomoAddress, cfg.mihomoSecret, cfg.ProbeURL, directClient(controllerTimeout)}
	telegram := telegramClient{cfg.telegramToken, cfg.chatID, directClient(telegramTimeout)}
	defer controller.client.CloseIdleConnections()
	defer telegram.client.CloseIdleConnections()
	return run(ctx, cfg, s, controller, telegram, net.InterfaceAddrs)
}

func run(ctx context.Context, cfg config, s *observerState, controller mihomoClient, telegram telegramClient, getAddresses func() ([]net.Addr, error)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	telegramEnabled := telegram.token != ""
	vipTicker := time.NewTicker(time.Duration(cfg.VIPIntervalSeconds) * time.Second)
	defer vipTicker.Stop()
	probeTicker := time.NewTicker(time.Duration(cfg.ProbeIntervalSeconds) * time.Second)
	defer probeTicker.Stop()
	probeResults := make(chan []probeResult, 1)
	deliveryResults := make(chan deliveryResult, 1)
	probeRunning, deliveryRunning := true, false
	go collectProbes(ctx, controller, cfg.Exits, probeResults)
	s.observeVIP(vipOwner(cfg.vip, getAddresses), time.Now().UTC(), telegramEnabled)
	if err := s.persist(cfg.StateDir); err != nil {
		return fmt.Errorf("cannot initialize observer state: %w", err)
	}
	for {
		if telegramEnabled && !deliveryRunning && ctx.Err() == nil {
			if event := s.reserveDelivery(time.Now().UTC()); event != nil {
				if err := s.save(cfg.StateDir); err != nil {
					return fmt.Errorf("cannot record pending Telegram delivery: %w", err)
				}
				deliveryRunning = true
				go func() { deliveryResults <- telegram.send(ctx, *event) }()
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-vipTicker.C:
			now := time.Now().UTC()
			if s.observeVIP(vipOwner(cfg.vip, getAddresses), now, telegramEnabled) {
				if err := s.save(cfg.StateDir); err != nil {
					return fmt.Errorf("cannot record VIP transition: %w", err)
				}
			}
			if err := s.publish(cfg.StateDir); err != nil {
				return fmt.Errorf("cannot publish observer status: %w", err)
			}
		case <-probeTicker.C:
			if !probeRunning {
				probeRunning = true
				go collectProbes(ctx, controller, cfg.Exits, probeResults)
			}
		case results := <-probeResults:
			if ctx.Err() != nil {
				return nil
			}
			probeRunning = false
			s.observeExits(results, time.Now().UTC(), telegramEnabled)
			if err := s.persist(cfg.StateDir); err != nil {
				return fmt.Errorf("cannot record exit probe results: %w", err)
			}
		case result := <-deliveryResults:
			if ctx.Err() != nil {
				return nil
			}
			deliveryRunning = false
			s.finishDelivery(result, time.Now().UTC())
			if err := s.persist(cfg.StateDir); err != nil {
				return fmt.Errorf("cannot record Telegram delivery result: %w", err)
			}
		}
	}
}

func collectProbes(ctx context.Context, controller mihomoClient, names []string, output chan<- []probeResult) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	results := make([]probeResult, len(names))
	for i, name := range names {
		wg.Go(func() {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				return
			}
			results[i] = controller.probe(ctx, name)
			results[i].CheckedAt = time.Now().UTC()
		})
	}
	wg.Wait()
	output <- results
}

func vipOwner(vip netip.Addr, get func() ([]net.Addr, error)) string {
	if !vip.IsValid() {
		return "unknown"
	}
	addresses, err := get()
	if err != nil {
		return "unknown"
	}
	for _, address := range addresses {
		text, _, _ := strings.Cut(address.String(), "/")
		if addr, err := netip.ParseAddr(text); err == nil && addr.WithZone("").Unmap() == vip {
			return "local"
		}
	}
	return "not_local"
}

func lockDirectory(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("cannot create observer state directory: %w", err)
	}
	metadata, err := os.Lstat(dir)
	if err != nil || !metadata.IsDir() || metadata.Mode().Perm() != 0700 {
		return nil, errors.New("observer state directory must have mode 0700")
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("cannot open observer state lock: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("observer state is already locked or filesystem locks are unavailable")
	}
	return lock, nil
}
