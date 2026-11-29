package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const standbyID = "standby"

type clusterInput struct {
	Mode           string `json:"mode"`
	Address        string `json:"address"`
	Port           int    `json:"port"`
	User           string `json:"user"`
	HostKey        string `json:"host_key"`
	PrivateKey     string `json:"private_key,omitempty"`
	PrimaryAddress string `json:"primary_address"`
	VIP            string `json:"vip"`
	Interface      string `json:"interface"`
	VRID           int    `json:"vrid"`
	CopyMihomo     bool   `json:"copy_mihomo,omitempty"`
	AdminVIP       bool   `json:"admin_vip,omitempty"`
	SyncFakeIP     bool   `json:"sync_fake_ip,omitempty"`
	PrimarySSHPort int    `json:"primary_ssh_port,omitempty"`
}

type clusterEnrollment struct {
	Cluster        clusterInput `json:"cluster"`
	LocalID        string       `json:"local_id"`
	Remote         host         `json:"standby"`
	VIPFingerprint string       `json:"vip_fingerprint,omitempty"`
}

type clusterFacts struct {
	VIPPresent       bool     `json:"vip_present"`
	VIPConfigured    bool     `json:"vip_configured"`
	WGPublicKey      string   `json:"wg_public_key"`
	WGListenPort     int      `json:"wg_listen_port"`
	WGPeersDigest    string   `json:"wg_peers_digest"`
	WGAddresses      []string `json:"wg_addresses"`
	KeepalivedActive bool     `json:"keepalived_active"`
	SupportsCreate   bool     `json:"supports_create"`
	SupportsWGClone  bool     `json:"supports_wg_clone"`
	SupportsWGImport bool     `json:"supports_wg_import"`
	Revision         string   `json:"revision"`
}

type clusterPreview struct {
	ID             string    `json:"id"`
	ExpiresAt      time.Time `json:"expires_at"`
	Mode           string    `json:"mode"`
	Address        string    `json:"address"`
	PrimaryAddress string    `json:"primary_address"`
	VIP            string    `json:"vip"`
	Interface      string    `json:"interface"`
	VRID           int       `json:"vrid,omitempty"`
	Owner          string    `json:"owner,omitempty"`
	Steps          []string  `json:"steps"`
	AdminURL       string    `json:"admin_url,omitempty"`
}

type clusterDraft struct {
	View            clusterPreview
	Desired         clusterInput
	Local           host
	Signer          ssh.Signer
	Expected        [2]string
	Clone           bool
	Mihomo          clusterMihomoFacts
	Gateway         clusterGatewayFacts
	StandbyRevision string
}

type clusterView struct {
	Configured      bool     `json:"configured"`
	Hosts           []string `json:"hosts"`
	Interface       string   `json:"interface,omitempty"`
	VIP             string   `json:"vip,omitempty"`
	Mode            string   `json:"mode,omitempty"`
	Owner           string   `json:"owner,omitempty"`
	Status          string   `json:"status"`
	StandbyReadOnly bool     `json:"standby_read_only,omitempty"`
	ReadOnly        bool     `json:"read_only,omitempty"`
	Unreachable     []string `json:"unreachable,omitempty"`
	AdminURL        string   `json:"admin_url,omitempty"`
	VIPFingerprint  string   `json:"vip_fingerprint,omitempty"`
}

func realLANAddress(raw string) bool {
	ip, err := netip.ParseAddr(raw)
	return err == nil && ip.Is4() && ip.IsPrivate()
}

func (p clusterInput) validate() error {
	if p.Mode != "adopt" && p.Mode != "create" {
		return errors.New("Выберите создание или подключение кластера")
	}
	if !realLANAddress(p.Address) || !realLANAddress(p.PrimaryAddress) || !realLANAddress(p.VIP) ||
		p.Address == p.PrimaryAddress || p.Address == p.VIP || p.PrimaryAddress == p.VIP {
		return errors.New("Укажите три разных приватных IPv4-адреса")
	}
	if p.Port < 1 || p.Port > 65535 || !sshName.MatchString(p.User) {
		return errors.New("Укажите пользователя и порт SSH")
	}
	if !interfaceName.MatchString(p.Interface) {
		return errors.New("Укажите допустимое имя интерфейса WireGuard")
	}
	if p.Mode == "create" && (p.VRID < 1 || p.VRID > 255) {
		return errors.New("VRRP ID должен быть от 1 до 255")
	}
	if p.Mode == "adopt" && p.CopyMihomo {
		return errors.New("Перенос профиля Mihomo доступен при создании новой пары")
	}
	if p.SyncFakeIP && (p.Mode != "adopt" || !p.AdminVIP) {
		return errors.New("Для синхронизации Fake-IP выберите подключение готовой пары с общей админкой")
	}
	if p.AdminVIP && (p.PrimarySSHPort < 0 || p.PrimarySSHPort > 65535) {
		return errors.New("Укажите корректный SSH-порт первого узла")
	}
	_, err := parseHostKey(p.HostKey)
	return err
}

func (p clusterInput) arguments(primary bool) map[string]any {
	first, second := p.PrimaryAddress, p.Address
	if !primary {
		first, second = second, first
	}
	return map[string]any{"interface": p.Interface, "vip": p.VIP, "address": first, "peer_address": second}
}

func (c *controller) clusterConfig() clusterConfig {
	if enrolled := c.enrolled.Load(); enrolled != nil {
		return clusterConfig{[]string{enrolled.LocalID, enrolled.Remote.ID}, enrolled.Cluster.Interface, enrolled.Cluster.VIP}
	}
	return c.cfg.Cluster
}

func (c *controller) lookupHost(id string) (host, bool) {
	if enrolled := c.enrolled.Load(); enrolled != nil && enrolled.Remote.ID == id {
		return enrolled.Remote, true
	}
	h, ok := c.hosts[id]
	return h, ok
}

func (c *controller) standbyReadOnly(id string) bool {
	current := c.enrolled.Load()
	return current != nil && current.Remote.ID == id && current.Cluster.Mode == "adopt" && !current.Cluster.AdminVIP
}

func (c *controller) readOnly() bool {
	current := c.enrolled.Load()
	return c.cfg.ReadOnly || (current != nil && current.Cluster.Mode != "adopt" && current.Cluster.AdminVIP)
}

func (c *controller) registeredHosts() []host {
	if current := c.enrolled.Load(); current != nil {
		return append(slices.Clone(c.cfg.Hosts), current.Remote)
	}
	return c.cfg.Hosts
}

func (c *controller) loadCluster() error {
	raw, err := readPrivateFile(filepath.Join(c.cfg.StateDir, "cluster.json"), 65536)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var current clusterEnrollment
	if err != nil || json.Unmarshal(raw, &current) != nil || current.Cluster.PrivateKey != "" ||
		current.Cluster.validate() != nil || len(c.cfg.Cluster.Hosts) != 0 {
		return errors.New("invalid saved cluster enrollment")
	}
	local, hasLocal := c.hosts[current.LocalID]
	_, collision := c.hosts[standbyID]
	remote := current.Remote
	keyPath, pins := clusterIdentityPaths(c.cfg.StateDir, current.Cluster)
	if !hasLocal || local.Transport != "local" || collision || remote.ID != standbyID ||
		remote.Address != current.Cluster.Address || remote.Port != current.Cluster.Port ||
		remote.User != "nx-network-rpc" || remote.Transport != "ssh" || remote.Kind != "apu" ||
		remote.Key != keyPath || remote.KnownHosts != pins {
		return errors.New("saved cluster enrollment does not match controller topology")
	}
	c.enrolled.Store(&current)
	return nil
}

func (c *controller) clusterFacts(ctx context.Context, h host, p clusterInput, primary bool) (clusterFacts, error) {
	var facts clusterFacts
	if err := c.rpc(ctx, h, "cluster.inspect", p.arguments(primary), &facts); err != nil {
		return facts, err
	}
	if facts.Revision == "" || len(facts.Revision) > 160 {
		return facts, errRPC
	}
	return facts, nil
}

func clusterOwner(first, second bool, a, b string) (string, string) {
	switch {
	case first && second:
		return "", "double_owner"
	case first:
		return a, "ready"
	case second:
		return b, "ready"
	default:
		return "", "no_owner"
	}
}

func (c *controller) clusterStatus(ctx context.Context) clusterView {
	pair := c.clusterConfig()
	view := clusterView{Configured: len(pair.Hosts) == 2, Hosts: pair.Hosts, Interface: pair.Interface, VIP: pair.VIP, Status: "standalone", ReadOnly: c.readOnly()}
	if !view.Configured {
		view.Hosts = []string{}
		return view
	}
	view.Status = "unknown"
	current := c.enrolled.Load()
	var active [2]bool
	var failures [2]error
	var wait sync.WaitGroup
	for i, id := range pair.Hosts {
		target, ok := c.lookupHost(id)
		if !ok {
			return view
		}
		wait.Go(func() {
			if current == nil {
				var item wgSnapshot
				failures[i] = c.rpc(ctx, target, "wg.inventory", nil, &item)
				active[i] = item.Owner
			} else {
				facts, err := c.clusterFacts(ctx, target, current.Cluster, i == 0)
				failures[i], active[i] = err, facts.VIPPresent
			}
		})
	}
	wait.Wait()
	if current == nil {
		view.Mode = "adopt"
	} else {
		view.Mode = current.Cluster.Mode
		view.StandbyReadOnly = view.Mode == "adopt" && !current.Cluster.AdminVIP
		if current.Cluster.AdminVIP {
			view.AdminURL = c.clusterAdminURL(current.Cluster)
			view.VIPFingerprint = current.VIPFingerprint
		}
	}
	if view.AdminURL == "" && c.cfg.VIPWriteAddress != "" {
		view.AdminURL = "https://" + c.cfg.VIPWriteAddress + "/"
	}
	if failures[0] == nil && failures[1] == nil {
		view.Owner, view.Status = clusterOwner(active[0], active[1], pair.Hosts[0], pair.Hosts[1])
	} else {
		for i, failure := range failures {
			if failure != nil {
				view.Unreachable = append(view.Unreachable, pair.Hosts[i])
				continue
			}
			view.Status = "degraded"
			if active[i] {
				view.Owner = pair.Hosts[i]
			}
		}
	}
	return view
}

func validateClusterPair(p clusterInput, left, right clusterFacts) (bool, error) {
	clone := p.Mode == "create" && left.SupportsWGClone && right.SupportsWGImport
	if !validKey(left.WGPublicKey) || left.WGPublicKey != right.WGPublicKey ||
		left.WGListenPort < 1 || left.WGListenPort != right.WGListenPort ||
		len(left.WGAddresses) == 0 || !slices.Equal(left.WGAddresses, right.WGAddresses) ||
		left.WGPeersDigest == "" || left.WGPeersDigest != right.WGPeersDigest {
		if !clone || !validKey(left.WGPublicKey) || left.WGListenPort < 1 || len(left.WGAddresses) == 0 || right.WGPublicKey != "" {
			return false, errors.New("Нужны одинаковые настройки WireGuard на обоих узлах или управляемый интерфейс на первом и свободный интерфейс на резервном")
		}
	}
	if p.Mode == "adopt" {
		if p.SyncFakeIP && !left.VIPPresent {
			return false, errors.New("Для подключения совместного Fake-IP откройте мастер на текущем владельце VIP")
		}
		if !left.KeepalivedActive || !right.KeepalivedActive || !left.VIPConfigured ||
			!right.VIPConfigured || left.VIPPresent == right.VIPPresent {
			return false, errors.New("Нужны два работающих экземпляра Keepalived и ровно один владелец указанного VIP")
		}
	} else if left.VIPPresent || right.VIPPresent || !left.SupportsCreate || (!right.SupportsCreate && !clone) {
		return false, errors.New("Проверьте, что VIP свободен, Keepalived ещё не настроен и политика первого узла разрешает создание кластера")
	}
	return clone, nil
}

func (c *controller) previewCluster(ctx context.Context, input clusterInput) (clusterPreview, error) {
	if !c.writes.TryLock() {
		return clusterPreview{}, errBusy
	}
	defer c.writes.Unlock()
	if len(c.clusterConfig().Hosts) != 0 {
		return clusterPreview{}, errors.New("Кластер уже подключён")
	}
	if err := input.validate(); err != nil {
		return clusterPreview{}, err
	}
	key, _ := parseHostKey(input.HostKey)
	input.HostKey = authorizedKey(key)
	var local host
	for _, h := range c.cfg.Hosts {
		if h.Transport == "local" {
			local = h
			break
		}
	}
	if _, exists := c.hosts[standbyID]; local.ID == "" || exists {
		return clusterPreview{}, errors.New("Нужен локальный узел и свободное имя резервного узла")
	}
	signer, err := parseEnrollmentSigner(input.PrivateKey)
	input.PrivateKey = ""
	if err != nil {
		return clusterPreview{}, err
	}
	primary, err := c.clusterFacts(ctx, local, input, true)
	if err != nil {
		return clusterPreview{}, fmt.Errorf("Первый узел: %w", err)
	}
	standby, err := inspectStandby(ctx, input, signer)
	if err != nil {
		return clusterPreview{}, err
	}
	clone, err := validateClusterPair(input, primary, standby)
	if err != nil {
		return clusterPreview{}, err
	}
	var mihomo clusterMihomoFacts
	var gateway clusterGatewayFacts
	if input.CopyMihomo {
		mihomo, gateway, err = c.clusterProfile(ctx, local, input.Interface)
		if err != nil {
			return clusterPreview{}, err
		}
	} else if input.Mode == "create" {
		configured, err := c.clusterGateway(ctx, local, input.Interface)
		if err != nil {
			return clusterPreview{}, err
		}
		if configured.Enabled {
			return clusterPreview{}, errors.New("Для маршрута WireGuard через Mihomo включите перенос профиля Mihomo")
		}
	}
	if gateway.DNSMode == "fake-ip" || input.SyncFakeIP {
		if !input.AdminVIP {
			return clusterPreview{}, errors.New("Для совместного Fake-IP включите единый HTTPS-вход кластера")
		}
		if _, err := clusterFakeIPPackage(); err != nil {
			return clusterPreview{}, err
		}
	}
	var standbyRevision string
	if input.AdminVIP {
		standbyAdmin, err := c.clusterAdminPreflight(ctx, input, signer)
		if err != nil {
			return clusterPreview{}, err
		}
		standbyRevision = standbyAdmin.Revision
	}
	view := clusterPreview{
		ID: rand.Text(), ExpiresAt: time.Now().Add(5 * time.Minute), Mode: input.Mode,
		Address: input.Address, PrimaryAddress: input.PrimaryAddress, VIP: input.VIP,
		Interface: input.Interface, VRID: input.VRID,
	}
	if input.Mode == "adopt" {
		view.Owner, _ = clusterOwner(primary.VIPPresent, standby.VIPPresent, local.ID, standbyID)
		view.Steps = []string{"Подключить инвентарь через ограниченный SSH и проверить текущего владельца VIP"}
		if input.AdminVIP {
			view.AdminURL = c.clusterAdminURL(input)
			view.Steps = append(view.Steps, "Сохранить предыдущие настройки аддона и подключить обе админки через VIP", "Выдать доступ только к выбранному WireGuard и разрешённым операциям Mihomo")
		}
		if input.SyncFakeIP {
			view.Steps = append(view.Steps, "Проверить конфигурацию Mihomo и включить совместный Fake-IP на резерве, затем на основном")
		}
	} else {
		view.Steps = []string{"Установить ограниченный SSH-помощник и зависимости на резервном узле"}
		if clone {
			view.Steps = append(view.Steps, "Передать управляемый интерфейс WireGuard резервному узлу в зашифрованном виде")
		}
		if input.CopyMihomo {
			view.Steps = append(view.Steps, fmt.Sprintf("Перенести на резерв подписки Mihomo (%d), правила (%d) и режим маршрутизации", mihomo.Subscriptions, mihomo.Rules))
		}
		if gateway.Enabled {
			view.Steps = append(view.Steps, "Настроить на резерве маршрут WireGuard через Mihomo")
			if gateway.DNSMode == "fake-ip" {
				view.Steps = append(view.Steps, "Включить совместную выдачу Fake-IP на обеих машинах")
				if gateway.LANDNS {
					view.Steps = append(view.Steps, "Подключить LAN-резолвер по реальному адресу резервного узла")
				}
			}
		}
		view.Steps = append(view.Steps, "Проверить и подготовить Keepalived на обеих машинах", "Запустить основной узел, затем резервный и подтвердить владельца VIP")
		if input.AdminVIP {
			view.AdminURL = c.clusterAdminURL(input)
			view.Steps = append(view.Steps, "Установить админку на резерве и настроить единый HTTPS-вход по VIP в режиме чтения")
		}
	}
	c.mu.Lock()
	c.clusterDraft = &clusterDraft{View: view, Desired: input, Local: local, Signer: signer,
		Expected: [2]string{primary.Revision, standby.Revision}, Clone: clone, Mihomo: mihomo, Gateway: gateway, StandbyRevision: standbyRevision}
	c.mu.Unlock()
	time.AfterFunc(time.Until(view.ExpiresAt), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.clusterDraft != nil && c.clusterDraft.View.ID == view.ID {
			c.clusterDraft = nil
		}
	})
	return view, nil
}

func (c *controller) applyCluster(id string) (clusterView, error) {
	if !c.writes.TryLock() {
		return clusterView{}, errBusy
	}
	defer c.writes.Unlock()
	c.mu.Lock()
	plan := c.clusterDraft
	if plan != nil && plan.View.ID == id {
		c.clusterDraft = nil
	}
	c.mu.Unlock()
	if plan == nil || plan.View.ID != id || time.Now().After(plan.View.ExpiresAt) || len(c.clusterConfig().Hosts) != 0 {
		return clusterView{}, errors.New("Предпросмотр устарел. Проверьте параметры ещё раз")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	input := plan.Desired
	first, err := c.clusterFacts(ctx, plan.Local, input, true)
	if err != nil {
		return clusterView{}, err
	}
	second, err := inspectStandby(ctx, input, plan.Signer)
	if err != nil {
		return clusterView{}, err
	}
	if _, err = validateClusterPair(input, first, second); err != nil {
		return clusterView{}, err
	}
	if first.Revision != plan.Expected[0] || second.Revision != plan.Expected[1] {
		return clusterView{}, errors.New("Состояние узла изменилось после предпросмотра")
	}
	if input.CopyMihomo {
		profile, gateway, err := c.clusterProfile(ctx, plan.Local, input.Interface)
		if err != nil {
			return clusterView{}, err
		}
		if profile.Revision != plan.Mihomo.Revision || gateway != plan.Gateway {
			return clusterView{}, errors.New("Профиль Mihomo или маршрут WireGuard изменился после предпросмотра")
		}
	} else if input.Mode == "create" {
		configured, err := c.clusterGateway(ctx, plan.Local, input.Interface)
		if err != nil {
			return clusterView{}, err
		}
		if configured.Enabled {
			return clusterView{}, errors.New("Маршрут WireGuard через Mihomo изменился после предпросмотра")
		}
	}

	row := job{jobView: jobView{ID: id, Kind: "cluster." + input.Mode, Status: "applying", CreatedAt: time.Now(), Summary: "Подключить резервный узел"}}
	if err := c.journal.save(row); err != nil {
		return clusterView{}, errors.New("Журнал недоступен")
	}
	current, view, applyErr := c.enrollCluster(ctx, plan, &row)
	if applyErr != nil {
		row.Status, row.Detail = "failed", applyErr.Error()
		if len(row.Receipts) > 0 {
			row.Status = "rolled_back"
			if !c.rollbackCluster(current, &row, plan.Signer) {
				row.Status = "rollback_failed"
				applyErr = fmt.Errorf("%w. Один из узлов не подтвердил откат изменений", applyErr)
			}
		}
		if errors.Is(applyErr, errRPC) && row.Status != "rolled_back" {
			row.Status = "unknown"
			applyErr = fmt.Errorf("%w. Проверьте статус узлов перед повтором", applyErr)
		}
		_ = c.journal.save(row)
		return clusterView{}, applyErr
	}
	row.Status, row.Receipts = "done", nil
	if err := c.journal.save(row); err != nil {
		return view, errors.New("Кластер подключён. Результат не удалось записать в журнал")
	}
	return view, nil
}

func (c *controller) enrollCluster(ctx context.Context, plan *clusterDraft, row *job) (clusterEnrollment, clusterView, error) {
	input := plan.Desired
	view := clusterView{}
	current := clusterEnrollment{Cluster: input, LocalID: plan.Local.ID}
	var err error
	if input.Mode == "adopt" && input.AdminVIP {
		current.Remote, _, err = createStandbyIdentity(c.cfg.StateDir, input)
	} else {
		current.Remote, err = enrollStandby(ctx, c.cfg.StateDir, input, plan.Signer, plan.Gateway.Enabled)
	}
	if err != nil {
		return current, view, err
	}
	targets := [2]host{plan.Local, current.Remote}
	first, err := c.clusterFacts(ctx, targets[0], input, true)
	if err != nil {
		return current, view, err
	}
	var second clusterFacts
	if input.Mode == "adopt" && input.AdminVIP {
		second, err = inspectStandby(ctx, input, plan.Signer)
	} else {
		second, err = c.clusterFacts(ctx, targets[1], input, false)
	}
	if err != nil {
		return current, view, err
	}
	if _, err = validateClusterPair(input, first, second); err != nil {
		return current, view, err
	}
	if first.Revision != plan.Expected[0] || second.Revision != plan.Expected[1] {
		return current, view, errors.New("Состояние узла изменилось во время подключения")
	}
	if input.Mode == "create" {
		if plan.Clone {
			if err := c.cloneClusterWG(ctx, input, targets, row); err != nil {
				return current, view, err
			}
			second, err = c.clusterFacts(ctx, targets[1], input, false)
			if err != nil {
				return current, view, err
			}
			if again, pairErr := validateClusterPair(input, first, second); again || pairErr != nil {
				return current, view, errors.New("Резервный узел не подтвердил перенесённый интерфейс WireGuard")
			}
		}
		if input.CopyMihomo {
			if err := c.cloneClusterMihomo(ctx, targets, plan.Mihomo, row); err != nil {
				return current, view, err
			}
		}
		if plan.Gateway.Enabled {
			if err := c.cloneClusterGateway(ctx, targets[1], input, plan.Gateway, row); err != nil {
				return current, view, err
			}
		}
		revisions := [2]string{first.Revision, second.Revision}
		var tokens [2]string
		for _, i := range []int{1, 0} {
			args := input.arguments(i == 0)
			tokens[i] = clusterToken()
			args["vrid"], args["primary"], args["revision"], args["token"] = input.VRID, i == 0, revisions[i], tokens[i]
			row.Receipts = append(row.Receipts, receipt{targets[i].ID, tokens[i]})
			if err = c.journal.save(*row); err != nil {
				return current, view, errors.New("Журнал не подтвердил подготовку Keepalived")
			}
			var result struct {
				Token string `json:"token"`
			}
			if err = c.rpc(ctx, targets[i], "cluster.apply", args, &result); err != nil {
				return current, view, err
			}
			if result.Token != tokens[i] {
				return current, view, errRPC
			}
		}
		for i, target := range targets {
			var result map[string]any
			if err = c.rpc(ctx, target, "cluster.activate", map[string]any{"token": tokens[i]}, &result); err != nil {
				return current, view, err
			}
		}
	}
	if input.Mode != "adopt" || !input.AdminVIP {
		view, err = c.confirmCluster(ctx, current, targets)
		if err != nil {
			return current, view, err
		}
	}
	if input.AdminVIP {
		fingerprint, err := c.installClusterAdmin(ctx, plan, targets, row)
		if err != nil {
			return current, view, err
		}
		current.VIPFingerprint = fingerprint
		if input.Mode == "adopt" {
			view, err = c.confirmCluster(ctx, current, targets)
			if err != nil {
				return current, view, err
			}
		}
		view.ReadOnly, view.AdminURL, view.VIPFingerprint = input.Mode == "create", c.clusterAdminURL(input), fingerprint
	}
	raw, err := json.Marshal(current)
	if err != nil || writePrivateFile(filepath.Join(c.cfg.StateDir, "cluster.json"), raw) != nil {
		return current, view, errors.New("Не удалось сохранить конфигурацию кластера")
	}
	c.enrolled.Store(&current)
	return current, view, nil
}

func (c *controller) confirmCluster(ctx context.Context, current clusterEnrollment, targets [2]host) (clusterView, error) {
	view := clusterView{Configured: true, Hosts: []string{targets[0].ID, targets[1].ID},
		Mode: current.Cluster.Mode, VIP: current.Cluster.VIP, Interface: current.Cluster.Interface, StandbyReadOnly: current.Cluster.Mode == "adopt" && !current.Cluster.AdminVIP}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var stableAt time.Time
	var lastOwner string
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		first, err := c.clusterFacts(ctx, targets[0], current.Cluster, true)
		if err != nil {
			return view, err
		}
		second, err := c.clusterFacts(ctx, targets[1], current.Cluster, false)
		if err != nil {
			return view, err
		}
		view.Owner, view.Status = clusterOwner(first.VIPPresent, second.VIPPresent, targets[0].ID, targets[1].ID)
		ready := view.Status == "ready" && first.KeepalivedActive && second.KeepalivedActive && first.VIPConfigured && second.VIPConfigured
		if !ready {
			stableAt = time.Time{}
		} else {
			if stableAt.IsZero() || view.Owner != lastOwner {
				stableAt = time.Now()
			}
			// Wait beyond BACKUP's election timeout. A blocked VRRP path can
			// look healthy until the standby elects itself independently.
			if current.Cluster.Mode == "adopt" || time.Since(stableAt) >= 5*time.Second {
				return view, nil
			}
		}
		lastOwner = view.Owner
		if view.Status == "double_owner" {
			return view, errors.New("Оба узла захватили VIP. Проверьте, что LAN и файрвол пропускают VRRP между ними")
		}
		select {
		case <-ctx.Done():
			return view, errors.New("Не удалось подтвердить одного владельца VIP")
		case <-ticker.C:
		}
	}
}

func (c *controller) rollbackCluster(current clusterEnrollment, row *job, signers ...ssh.Signer) bool {
	var signer ssh.Signer
	if len(signers) != 0 {
		signer = signers[0]
	}
	resolved := true
	for _, item := range slices.Backward(slices.Clone(row.Receipts)) {
		target, _ := c.lookupHost(item.Host)
		if current.Remote.ID == item.Host {
			target = current.Remote
		}
		ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
		var result map[string]any
		op, args := "cluster.rollback", map[string]any{"token": item.Token}
		if kind, token, tagged := strings.Cut(item.Token, ":"); tagged {
			args["token"] = token
			switch kind {
			case "wg":
				op = "cluster.wg.rollback"
				args["interface"] = current.Cluster.Interface
			case "mihomo":
				op = "cluster.mihomo.rollback"
			case "gateway":
				op = "gateway.rollback"
			case "ha":
				op = "cluster.ha.rollback"
			}
		}
		var err error
		if op == "cluster.ha.rollback" && current.Cluster.Mode == "adopt" && item.Host == current.Remote.ID {
			token, _ := args["token"].(string)
			if !clusterRollbackToken(token) || signer == nil {
				err = errRPC
			} else {
				_, err = runEnrollmentSSH(ctx, current.Cluster, signer, `/bin/sh -c 'if test -f /var/lib/nx-network-agent/cluster-ha.json; then exec /usr/bin/python3 /usr/local/lib/nx-network-agent/cluster_ha.py --rollback "$1"; fi' -- `+token, nil)
			}
		} else {
			err = c.rpc(ctx, target, op, args, &result)
		}
		cancel()
		if err != nil {
			resolved = false
		} else {
			row.Receipts = slices.DeleteFunc(row.Receipts, func(other receipt) bool { return other == item })
		}
	}
	return resolved
}

func clusterRollbackToken(token string) bool {
	decoded, err := hex.DecodeString(token)
	return len(token) == 32 && err == nil && hex.EncodeToString(decoded) == token
}

func clusterToken() string {
	var bytes [16]byte
	_, _ = rand.Read(bytes[:])
	return hex.EncodeToString(bytes[:])
}

func (c *controller) cloneClusterWG(ctx context.Context, input clusterInput, targets [2]host, row *job) error {
	token := clusterToken()
	row.Receipts = append(row.Receipts, receipt{targets[1].ID, "wg:" + token})
	if err := c.journal.save(*row); err != nil {
		return errors.New("Журнал не подтвердил подготовку WireGuard")
	}
	args := map[string]any{"interface": input.Interface, "token": token}
	var key struct {
		Certificate string `json:"certificate"`
	}
	if err := c.rpc(ctx, targets[1], "cluster.wg.prepare", args, &key); err != nil {
		return err
	}
	var packet struct {
		Envelope string `json:"envelope"`
	}
	if err := c.rpc(ctx, targets[0], "cluster.wg.seal", map[string]any{"interface": input.Interface, "certificate": key.Certificate}, &packet); err != nil {
		return err
	}
	args["envelope"] = packet.Envelope
	var result struct {
		Imported bool `json:"imported"`
	}
	if err := c.rpc(ctx, targets[1], "cluster.wg.import", args, &result); err != nil {
		return err
	}
	if !result.Imported {
		return errRPC
	}
	return nil
}

func (c *controller) clusterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/cluster", c.admin(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := c.inventoryContext(r.Context())
		defer cancel()
		replyJSON(w, http.StatusOK, c.clusterStatus(ctx))
	}))
	mux.HandleFunc("POST /api/cluster/host-key", c.admin(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Address string `json:"address"`
			Port    int    `json:"port"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		key, err := probeHostKey(r.Context(), req.Address, req.Port)
		if err != nil {
			replyError(w, http.StatusUnprocessableEntity, err)
			return
		}
		replyJSON(w, http.StatusOK, map[string]string{"host_key": authorizedKey(key), "fingerprint": ssh.FingerprintSHA256(key)})
	}))
	mux.HandleFunc("POST /api/cluster/preview", c.admin(func(w http.ResponseWriter, r *http.Request) {
		var req clusterInput
		if !readJSON(w, r, &req) {
			return
		}
		view, err := c.previewCluster(r.Context(), req)
		req.PrivateKey = ""
		if err != nil {
			replyError(w, http.StatusUnprocessableEntity, err)
			return
		}
		replyJSON(w, http.StatusCreated, view)
	}))
	mux.HandleFunc("POST /api/cluster/apply", c.admin(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if !readJSON(w, r, &req) {
			return
		}
		view, err := c.applyCluster(req.ID)
		if err != nil {
			replyError(w, http.StatusConflict, err)
			return
		}
		replyJSON(w, http.StatusOK, view)
	}))
}
