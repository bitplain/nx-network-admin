package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
)

const replicaUpdateArchiveLimit = 40 << 20

var replicaUpdateTag = regexp.MustCompile(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func updateReplica(configPath, tag string, archive io.Reader) error {
	if os.Geteuid() == 0 {
		return errors.New("Запустите передачу обновления от имени службы аддона")
	}
	cfg, err := privateConfig(configPath)
	if err != nil {
		return err
	}
	c := newController(cfg, nil, callAgent)
	if err := c.loadCluster(); err != nil {
		return err
	}
	return c.relayReplicaUpdate(context.Background(), tag, archive)
}

func (c *controller) relayReplicaUpdate(ctx context.Context, tag string, archive io.Reader) error {
	if !replicaUpdateTag.MatchString(tag) {
		return errors.New("Для обновления резерва укажите версию формата vX.Y.Z")
	}
	saved := c.enrolled.Load()
	if saved == nil || !saved.Cluster.AdminVIP || (saved.Cluster.Mode != "create" && saved.Cluster.Mode != "adopt") {
		return errors.New("Обновление пары доступно на основном узле с настроенной через мастер админкой VIP")
	}
	listenIP, _, err := net.SplitHostPort(c.cfg.Listen)
	if err != nil || listenIP != saved.Cluster.PrimaryAddress {
		return errors.New("Адрес текущего контроллера расходится с адресом основного узла")
	}
	peer := saved.Remote
	key, err := parseHostKey(saved.Cluster.HostKey)
	if err != nil {
		return err
	}
	pinnedAddress := peer.Address
	if peer.Port != 22 {
		pinnedAddress = fmt.Sprintf("[%s]:%d", peer.Address, peer.Port)
	}
	pins, err := readPrivateFile(peer.KnownHosts, 4096)
	if err != nil || string(pins) != pinnedAddress+" "+authorizedKey(key)+"\n" {
		return errors.New("Закреплённый SSH-ключ резерва расходится с записью подключения")
	}
	packageData, err := io.ReadAll(io.LimitReader(archive, replicaUpdateArchiveLimit+1))
	if err != nil {
		return errors.New("Не удалось прочитать архив обновления резерва")
	}
	if len(packageData) > replicaUpdateArchiveLimit || !bytes.HasPrefix(packageData, []byte{0x1f, 0x8b}) {
		return errors.New("Ожидался gzip-архив обновления резерва размером до 40 МиБ")
	}
	var reply struct {
		Version string `json:"version"`
	}
	if err := c.rpc(ctx, peer, "cluster.update.install", map[string]any{"version": tag, "archive": packageData}, &reply); err != nil {
		var failure agentFailure
		if errors.As(err, &failure) && failure.reason == "operation is not supported" {
			return errors.New("SSH-помощник резерва нужно обновить до версии с поддержкой обновления пары")
		}
		return fmt.Errorf("Не удалось подтвердить обновление резервного узла (%w)", err)
	}
	if reply.Version != strings.TrimPrefix(tag, "v") {
		return errors.New("Резервный узел не подтвердил запрошенную версию")
	}
	return nil
}
