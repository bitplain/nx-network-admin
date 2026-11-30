package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/skip2/go-qrcode"
)

var (
	interfaceName                = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
	subscriptionName             = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	subscriptionStatePattern     = regexp.MustCompile(`^[a-f0-9]{64}$`)
	subscriptionGroupPattern     = regexp.MustCompile(`^[^,\x00-\x1f\x7f]{1,128}$`)
	subscriptionExitLabelPattern = regexp.MustCompile(`^[A-Za-z0-9]+ [1-9][0-9]?$`)
	mihomoDomainLabel            = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	errBusy                      = errors.New("Дождитесь завершения текущей операции")
)

type proposal struct {
	Kind         string   `json:"kind"`
	Hosts        []string `json:"hosts"`
	Interface    string   `json:"interface,omitempty"`
	Name         string   `json:"name,omitempty"`
	PublicKey    string   `json:"public_key,omitempty"`
	AllowedIPs   []string `json:"allowed_ips,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	DNS          []string `json:"dns,omitempty"`
	ClientRoutes []string `json:"client_routes,omitempty"`
	Addresses    []string `json:"addresses,omitempty"`
	Port         int      `json:"port,omitempty"`
	Provider     string   `json:"provider,omitempty"`
	Rules        []string `json:"rules,omitempty"`
	Domain       string   `json:"domain,omitempty"`
	DomainType   string   `json:"domain_type,omitempty"`
	FakeIP       bool     `json:"fake_ip,omitempty"`
	Automatic    bool     `json:"automatic,omitempty"`
	Action       string   `json:"action,omitempty"`
	URL          string   `json:"url,omitempty"`
	Route        string   `json:"route,omitempty"`
	Group        string   `json:"group,omitempty"`
	Exit         int      `json:"exit,omitempty"`
	PeerExit     *string  `json:"peer_exit,omitempty"`
	Members      []string `json:"members,omitempty"`
}

type peerExitSummary struct {
	Interface     string   `json:"interface"`
	Addresses     []string `json:"addresses"`
	Before        string   `json:"before"`
	After         string   `json:"after"`
	AffectedRules int      `json:"affected_rules"`
}

type mihomoFallbackSummary struct {
	Group  string   `json:"group"`
	Before []string `json:"before"`
	After  []string `json:"after"`
}

func safeMihomoMember(name string) bool {
	return subscriptionGroupPattern.MatchString(name) && name == strings.TrimSpace(name) && !strings.ContainsAny(name, "/?#@=&:")
}

func validMihomoMembers(members []string) bool {
	if len(members) == 0 || len(members) > 128 {
		return false
	}
	seen := make(map[string]bool, len(members))
	for _, name := range members {
		if !safeMihomoMember(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

type hostPreview struct {
	ID                string          `json:"id"`
	Revision          string          `json:"revision"`
	Summary           json.RawMessage `json:"summary"`
	SubscriptionState string          `json:"state_fingerprint,omitempty"`
}

type draftPlan struct {
	ID             string        `json:"id"`
	Summary        string        `json:"summary"`
	Hosts          []hostPreview `json:"hosts"`
	ClientRoutes   []string      `json:"client_routes,omitempty"`
	ClientDNS      []string      `json:"client_dns,omitempty"`
	ClientEndpoint string        `json:"client_endpoint,omitempty"`

	kind    string
	args    map[string]any
	expires time.Time
	active  string
	server  string
	config  string
	qr      string
}

type controller struct {
	cfg          settings
	hosts        map[string]host
	rpc          rpcFunc
	journal      *journal
	mu           sync.Mutex
	plans        map[string]draftPlan
	writes       sync.Mutex
	enrolled     atomic.Pointer[clusterEnrollment]
	clusterDraft *clusterDraft
}

func newController(cfg settings, journal *journal, rpc rpcFunc) *controller {
	c := &controller{cfg: cfg, hosts: make(map[string]host), rpc: rpc, journal: journal, plans: make(map[string]draftPlan)}
	for _, h := range cfg.Hosts {
		c.hosts[h.ID] = h
	}
	return c
}

type wgInterface struct {
	Name      string   `json:"name"`
	PublicKey string   `json:"public_key"`
	Addresses []string `json:"addresses"`
}

type wgSnapshot struct {
	Owner      bool          `json:"vip_owner"`
	Interfaces []wgInterface `json:"interfaces"`
}

type wgRevokeSummary struct {
	Interface string   `json:"interface"`
	PublicKey string   `json:"public_key"`
	Present   *bool    `json:"present"`
	Name      string   `json:"name,omitempty"`
	Allowed   []string `json:"allowed_ips"`
}

type mihomoRuleChangeSummary struct {
	Provider string   `json:"provider"`
	Group    string   `json:"group"`
	Rule     string   `json:"rule,omitempty"`
	Position int      `json:"position,omitempty"`
	FakeIP   *bool    `json:"fake_ip,omitempty"`
	Added    []string `json:"added,omitempty"`
	Removed  []string `json:"removed,omitempty"`
}

func canonicalMihomoDomain(value string) (string, error) {
	name := strings.TrimSuffix(value, ".")
	labels := strings.Split(name, ".")
	invalidDomain := errors.New("Укажите имя домена без схемы, порта и пути")
	if len(name) > 253 || strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", invalidDomain
	}
	for _, label := range labels {
		if !mihomoDomainLabel.MatchString(label) {
			return "", invalidDomain
		}
	}
	return strings.ToLower(name), nil
}

func prepareMihomoRuleChange(p proposal, args map[string]any) (string, error) {
	if !idPattern.MatchString(p.Provider) || p.Rules != nil {
		return "", errors.New("Укажите допустимое имя списка правил")
	}
	args["provider"] = p.Provider
	if p.Kind == "mihomo.domain" {
		if p.Domain == "" || p.Group != "" || p.FakeIP {
			return "", errors.New("Укажите домен и существующий список правил")
		}
	} else {
		switch p.Group {
		case "DIRECT", "PROXY", "NX-VPN":
			args["group"] = p.Group
		default:
			return "", errors.New("Выберите группу DIRECT, PROXY или NX-VPN")
		}
		if p.FakeIP {
			args["fake_ip"] = true
		}
	}
	if p.Domain == "" && p.DomainType == "" {
		return "", nil
	}
	if p.DomainType != "DOMAIN" && p.DomainType != "DOMAIN-SUFFIX" {
		return "", errors.New("Выберите точный домен или домен с поддоменами")
	}
	name, err := canonicalMihomoDomain(p.Domain)
	if err != nil {
		return "", err
	}
	args["domain"], args["domain_type"] = name, p.DomainType
	return p.DomainType + "," + name, nil
}

func revokeSummary(raw json.RawMessage, request map[string]any) (wgRevokeSummary, error) {
	var found wgRevokeSummary
	if err := json.Unmarshal(raw, &found); err != nil ||
		found.Interface != request["interface"] || found.PublicKey != request["public_key"] ||
		found.Present == nil {
		return wgRevokeSummary{}, errRPC
	}
	slices.Sort(found.Allowed)
	return found, nil
}

type gatewaySnapshot struct {
	Enabled    bool   `json:"enabled"`
	Interface  string `json:"interface"`
	DNSAddress string `json:"dns_address"`
	Bootstrap  struct {
		Endpoint string `json:"endpoint"`
	} `json:"bootstrap"`
}

type gatewayProfile struct {
	Routes   []string
	DNS      []string
	Endpoint string
}

func (c *controller) gatewayProfileDefaults(ctx context.Context, targets []string, name string) (gatewayProfile, error) {
	var defaults gatewayProfile
	if !strings.HasPrefix(name, "wg-nx") {
		return defaults, nil
	}
	configured, ready := 0, 0
	var dnsAddress string
	for _, id := range targets {
		var state gatewaySnapshot
		target, _ := c.lookupHost(id)
		if c.rpc(ctx, target, "gateway.inventory", nil, &state) == nil && state.Interface == name {
			configured++
			if state.Enabled {
				ready++
				if ready > 1 && dnsAddress != state.DNSAddress {
					return defaults, errors.New("DNS шлюза различается на участниках пары")
				}
				dnsAddress = state.DNSAddress
				if len(targets) == 1 {
					defaults.Endpoint = state.Bootstrap.Endpoint
				}
			}
		}
	}
	if configured == 0 {
		return defaults, nil
	}
	if ready != len(targets) {
		return gatewayProfile{}, errors.New("Шлюз Mihomo на интерфейсе пока не готов на всех выбранных узлах")
	}
	defaults.Routes = []string{"0.0.0.0/0", "::/0"}
	if addr, err := netip.ParseAddr(dnsAddress); err == nil && addr.Is4() && !addr.IsUnspecified() {
		defaults.DNS = []string{addr.String()}
	}
	return defaults, nil
}

func (c *controller) clusterOrder(ctx context.Context, hosts []string, iface string) ([]string, string, string, []string, error) {
	pair := c.clusterConfig()
	corder := pair.Hosts
	if len(corder) != 2 || len(hosts) != 2 || !slices.Contains(hosts, corder[0]) || !slices.Contains(hosts, corder[1]) {
		return nil, "", "", nil, errors.New("Выберите оба зарегистрированных узла пары")
	}
	if iface == "" {
		iface = pair.Interface
	}
	var active string
	var server string
	var addresses []string
	enrolled := c.enrolled.Load()
	for _, id := range corder {
		target, _ := c.lookupHost(id)
		var info wgSnapshot
		if enrolled != nil {
			facts, err := c.clusterFacts(ctx, target, enrolled.Cluster, id == enrolled.LocalID)
			if err != nil {
				return nil, "", "", nil, err
			}
			info = wgSnapshot{Owner: facts.VIPPresent, Interfaces: []wgInterface{{Name: iface, PublicKey: facts.WGPublicKey, Addresses: facts.WGAddresses}}}
		} else if err := c.rpc(ctx, target, "wg.inventory", nil, &info); err != nil {
			return nil, "", "", nil, err
		}
		if info.Owner {
			if active != "" {
				return nil, "", "", nil, errors.New("VIP одновременно найден на двух узлах")
			}
			active = id
		}
		index := slices.IndexFunc(info.Interfaces, func(row wgInterface) bool { return row.Name == iface })
		if index < 0 || !validKey(info.Interfaces[index].PublicKey) {
			return nil, "", "", nil, errors.New("Не удалось подтвердить интерфейс на обоих узлах")
		}
		found := info.Interfaces[index]
		if server != "" && server != found.PublicKey {
			return nil, "", "", nil, errors.New("У интерфейсов пары разные серверные ключи")
		}
		server, addresses = found.PublicKey, found.Addresses
	}
	if active == "" {
		return nil, "", "", nil, errors.New("Владелец VIP не найден")
	}
	order := slices.Clone(corder)
	if order[0] == active {
		slices.Reverse(order)
	}
	return order, active, server, addresses, nil
}

func validKey(text string) bool {
	raw, err := base64.StdEncoding.DecodeString(text)
	return err == nil && len(raw) == 32 && base64.StdEncoding.EncodeToString(raw) == text
}

func prefixes(values []string, max int, peer bool) ([]string, error) {
	if len(values) < 1 || len(values) > max {
		return nil, errors.New("Укажите допустимые адреса или подсети")
	}
	out := make([]string, 0, len(values))
	seen := map[netip.Prefix]bool{}
	for _, value := range values {
		pre, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || pre.Addr().Is4In6() || pre.Addr().IsMulticast() || (peer && (pre.Bits() != pre.Addr().BitLen() || pre.Addr().IsUnspecified())) {
			return nil, errors.New("Неверный IP-адрес или подсеть")
		}
		if seen[pre] {
			return nil, errors.New("Адреса не должны повторяться")
		}
		seen[pre] = true
		out = append(out, pre.String())
	}
	return out, nil
}

func clientConfig(p proposal, server string, networks []string, key *ecdh.PrivateKey) (string, string, error) {
	address, port, err := net.SplitHostPort(p.Endpoint)
	if err != nil || !(net.ParseIP(address) != nil || dnsName.MatchString(address)) {
		return "", "", errors.New("Укажите адрес WireGuard с портом")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return "", "", errors.New("Неверный порт WireGuard")
	}
	routes := p.ClientRoutes
	if len(routes) == 0 {
		for _, address := range networks {
			if pre, err := netip.ParsePrefix(address); err == nil {
				routes = append(routes, pre.Masked().String())
			}
		}
	}
	routes, err = prefixes(routes, 16, false)
	if err != nil {
		return "", "", err
	}
	for i, route := range routes {
		pre, _ := netip.ParsePrefix(route)
		routes[i] = pre.Masked().String()
	}
	var dns []string
	if len(p.DNS) > 4 {
		return "", "", errors.New("Укажите до четырёх DNS-адресов")
	}
	for _, value := range p.DNS {
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() {
			return "", "", errors.New("Неверный DNS-адрес")
		}
		dns = append(dns, ip.String())
	}
	var conf strings.Builder
	fmt.Fprintf(&conf, "[Interface]\nPrivateKey = %s\nAddress = %s\n", base64.StdEncoding.EncodeToString(key.Bytes()), strings.Join(p.AllowedIPs, ", "))
	if len(dns) > 0 {
		fmt.Fprintf(&conf, "DNS = %s\n", strings.Join(dns, ", "))
	}
	fmt.Fprintf(&conf, "\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		server, net.JoinHostPort(address, strconv.Itoa(portNumber)), strings.Join(routes, ", "))
	config := conf.String()
	png, err := qrcode.Encode(config, qrcode.Low, 280)
	if err != nil {
		return "", "", errors.New("Не удалось сформировать QR")
	}
	return config, "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}

func (c *controller) preview(ctx context.Context, p proposal) (draftPlan, error) {
	out := draftPlan{kind: p.Kind, args: make(map[string]any), expires: time.Now().Add(10 * time.Minute)}
	if len(p.Hosts) == 0 || len(p.Hosts) > 2 || (len(p.Hosts) == 2 && p.Hosts[0] == p.Hosts[1]) {
		return out, errors.New("Выберите один хост или пару APU")
	}
	if err := c.verifyVIPProposal(ctx, p); err != nil {
		return out, err
	}
	for _, id := range p.Hosts {
		if _, ok := c.lookupHost(id); !ok {
			return out, errors.New("Хост не зарегистрирован")
		}
		if c.standbyReadOnly(id) {
			return out, errors.New("Резервный узел существующего кластера подключён только для чтения")
		}
	}
	order := p.Hosts
	var expectedRule string
	switch p.Kind {
	case "wg.revoke":
		if !interfaceName.MatchString(p.Interface) || !validKey(p.PublicKey) {
			return out, errors.New("Неверный интерфейс или публичный ключ клиента")
		}
		pair := c.clusterConfig()
		if len(order) == 2 {
			if p.Interface != pair.Interface {
				return out, errors.New("Для пары доступен только настроенный HA-интерфейс")
			}
			var err error
			order, out.active, out.server, _, err = c.clusterOrder(ctx, order, p.Interface)
			if err != nil {
				return out, err
			}
		} else if p.Interface == pair.Interface && slices.Contains(pair.Hosts, order[0]) {
			return out, errors.New("Для действующего HA-интерфейса выберите обе APU")
		}
		out.args["interface"], out.args["public_key"] = p.Interface, p.PublicKey
		out.Summary = "Отозвать профиль WireGuard " + p.Interface
	case "wg.peer":
		if !idPattern.MatchString(p.Name) || !interfaceName.MatchString(p.Interface) {
			return out, errors.New("Неверное имя профиля или интерфейса")
		}
		pair := c.clusterConfig()
		if len(p.Hosts) == 1 && p.Interface == pair.Interface && slices.Contains(pair.Hosts, p.Hosts[0]) {
			return out, errors.New("Для действующего HA-интерфейса выберите обе APU")
		}
		var networks []string
		var err error
		if len(order) == 2 {
			if p.Interface != pair.Interface {
				return out, errors.New("Для пары доступен только настроенный HA-интерфейс")
			}
			order, out.active, out.server, networks, err = c.clusterOrder(ctx, order, p.Interface)
		} else {
			var found wgSnapshot
			target, _ := c.lookupHost(order[0])
			err = c.rpc(ctx, target, "wg.inventory", nil, &found)
			for _, iface := range found.Interfaces {
				if iface.Name == p.Interface {
					out.server, networks = iface.PublicKey, iface.Addresses
				}
			}
		}
		if err != nil {
			return out, err
		}
		if !validKey(out.server) {
			return out, errors.New("Интерфейс WireGuard не найден или выключен")
		}
		p.AllowedIPs, err = prefixes(p.AllowedIPs, 2, true)
		if err != nil {
			return out, err
		}
		if len(p.ClientRoutes) == 0 || p.Endpoint == "" || len(p.DNS) == 0 {
			defaults, err := c.gatewayProfileDefaults(ctx, order, p.Interface)
			if err != nil {
				return out, err
			}
			if len(p.ClientRoutes) == 0 {
				p.ClientRoutes = defaults.Routes
			}
			if p.Endpoint == "" {
				p.Endpoint = defaults.Endpoint
			}
			if len(p.DNS) == 0 {
				p.DNS = defaults.DNS
			}
		}
		out.ClientRoutes = p.ClientRoutes
		out.ClientDNS = p.DNS
		out.ClientEndpoint = p.Endpoint
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return out, err
		}
		out.config, out.qr, err = clientConfig(p, out.server, networks, key)
		if err != nil {
			return out, err
		}
		out.args["interface"], out.args["name"], out.args["allowed_ips"] = p.Interface, p.Name, p.AllowedIPs
		out.args["public_key"] = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
		out.Summary = "Добавить WireGuard-профиль " + p.Name
	case "wg.interface":
		target, _ := c.lookupHost(order[0])
		if len(order) != 1 || (target.Kind != "apu" && target.Transport != "local") || !interfaceName.MatchString(p.Interface) ||
			!strings.HasPrefix(p.Interface, "wg-nx") || p.Port < 1024 || p.Port > 65535 {
			return out, errors.New("Для нового интерфейса выберите одну APU, имя wg-nx… и свободный UDP-порт")
		}
		addresses, err := prefixes(p.Addresses, 2, false)
		if err != nil {
			return out, err
		}
		out.args["interface"], out.args["addresses"], out.args["port"] = p.Interface, addresses, p.Port
		out.Summary = "Создать WireGuard-интерфейс " + p.Interface
	case "gateway":
		if len(order) != 1 || !interfaceName.MatchString(p.Interface) || !strings.HasPrefix(p.Interface, "wg-nx") {
			return out, errors.New("Выберите один хост и управляемый интерфейс wg-nx…")
		}
		pair := c.clusterConfig()
		if p.Interface == pair.Interface && slices.Contains(pair.Hosts, order[0]) {
			return out, errors.New("Для парного интерфейса настройте шлюз во время подключения резерва")
		}
		out.args["interface"] = p.Interface
		out.Summary = "Направить трафик " + p.Interface + " через Mihomo"
	case "mihomo.install":
		if len(order) != 1 {
			return out, errors.New("Установка Mihomo выполняется на одном хосте")
		}
		out.Summary = "Подготовить хост и установить Mihomo"
	case "mihomo.rules":
		if !idPattern.MatchString(p.Provider) || p.Rules == nil || len(p.Rules) > 350 {
			return out, errors.New("Нужны имя управляемого списка и до 350 правил")
		}
		if len(order) == 2 {
			var err error
			order, out.active, _, _, err = c.clusterOrder(ctx, order, "")
			if err != nil {
				return out, err
			}
		}
		out.args["provider"], out.args["rules"] = p.Provider, p.Rules
		out.Summary = "Обновить список правил " + p.Provider
	case "mihomo.domain", "mihomo.provider":
		var err error
		expectedRule, err = prepareMihomoRuleChange(p, out.args)
		if err != nil {
			return out, err
		}
		if len(order) == 2 {
			order, out.active, _, _, err = c.clusterOrder(ctx, order, "")
			if err != nil {
				return out, err
			}
		}
		if p.Kind == "mihomo.domain" {
			out.Summary = "Добавить домен в список " + p.Provider
		} else {
			out.Summary = "Создать список правил " + p.Provider
		}
	case "mihomo.peer_exit":
		if !interfaceName.MatchString(p.Interface) || !validKey(p.PublicKey) || p.PeerExit == nil ||
			(*p.PeerExit != "" && !safeMihomoMember(*p.PeerExit)) {
			return out, errors.New("Укажите клиента WireGuard и существующий VPN-выход или обычный маршрут")
		}
		pair := c.clusterConfig()
		if len(order) == 2 {
			if p.Interface != pair.Interface {
				return out, errors.New("Для пары доступен только настроенный HA-интерфейс")
			}
			var err error
			order, out.active, out.server, _, err = c.clusterOrder(ctx, order, p.Interface)
			if err != nil {
				return out, err
			}
		} else if p.Interface == pair.Interface && slices.Contains(pair.Hosts, order[0]) {
			return out, errors.New("Для действующего HA-интерфейса выберите обе APU")
		}
		out.args["interface"], out.args["public_key"], out.args["exit"] = p.Interface, p.PublicKey, *p.PeerExit
		out.Summary = "Изменить VPN-выход клиента WireGuard"
	case "mihomo.fallback":
		if !safeMihomoMember(p.Group) || !validMihomoMembers(p.Members) {
			return out, errors.New("Укажите существующую группу Mihomo и непустой список выходов по порядку")
		}
		if len(order) == 2 {
			var err error
			order, out.active, _, _, err = c.clusterOrder(ctx, order, "")
			if err != nil {
				return out, err
			}
		}
		out.args["group"], out.args["members"] = p.Group, p.Members
		out.Summary = "Изменить порядок выходов в " + p.Group
	case "mihomo.subscription":
		if p.Route != "" && p.Route != "direct" && p.Route != "vpn" {
			return out, errors.New("Укажите допустимый режим подписок")
		}
		if len(order) == 2 {
			var err error
			order, out.active, _, _, err = c.clusterOrder(ctx, order, "")
			if err != nil {
				return out, err
			}
		}
		if p.Automatic && p.Action != "upsert" {
			return out, errors.New("Автопереключение при создании указывается только для нового VPN-выхода")
		}
		validGroup := subscriptionGroupPattern.MatchString(p.Group) && p.Group == strings.TrimSpace(p.Group)
		if p.Action == "select" {
			if !subscriptionName.MatchString(p.Name) || !validGroup || p.Exit < 1 || p.Exit > 30 || p.URL != "" || p.Route != "" {
				return out, errors.New("Выберите выход подписки и разрешённую группу Mihomo")
			}
			out.args["name"], out.args["group"], out.args["exit"] = p.Name, p.Group, p.Exit
			out.Summary = "Выбрать выход VPN-подписки " + p.Name
		} else if p.Action == "fallback" {
			if !validGroup || strings.EqualFold(p.Group, "PROXY") || p.Name != "" || p.Exit != 0 || p.URL != "" || p.Route != "" {
				return out, errors.New("Для возврата на PROXY укажите отдельную группу Mihomo")
			}
			out.args["group"] = p.Group
			out.Summary = "Вернуть PROXY в группе " + p.Group
		} else if p.Group != "" || p.Exit != 0 {
			return out, errors.New("Группа и номер выхода нужны для выбора выхода подписки")
		} else if p.Action == "automatic" {
			if p.Name != "" || p.URL != "" || p.Route != "" {
				return out, errors.New("Включение автопереключения использует текущие подписки")
			}
			out.Summary = "Включить автопереключение VPN-выходов"
		} else if p.Action == "route" {
			if p.Name != "" || p.URL != "" || p.Route == "" {
				return out, errors.New("Для переключения укажите только маршрут")
			}
			out.Summary = "Изменить маршрут управляемых правил"
		} else {
			if !subscriptionName.MatchString(p.Name) || (p.Action != "upsert" && p.Action != "delete" && p.Action != "refresh") {
				return out, errors.New("Неверное имя подписки или действие")
			}
			out.args["name"] = p.Name
			if p.Action == "upsert" {
				u, err := url.ParseRequestURI(p.URL)
				if err != nil || len(p.URL) > 4096 || u.Scheme != "https" || u.Hostname() == "" ||
					u.User != nil || strings.Contains(p.URL, "#") {
					return out, errors.New("Нужна HTTPS-ссылка на подписку")
				}
				out.args["url"] = p.URL
				if p.Automatic {
					out.args["automatic"] = true
				}
			} else if p.URL != "" {
				return out, errors.New("Ссылка нужна только при добавлении или замене подписки")
			}
			if p.Action == "refresh" && p.Route != "" {
				return out, errors.New("При обновлении подписки маршрут сохраняется")
			}
			out.Summary = "Изменить VPN-подписку " + p.Name
		}
		out.args["action"] = p.Action
		if p.Route != "" {
			out.args["route"] = p.Route
		}
	default:
		return out, errors.New("Операция не поддерживается")
	}

	var revoked *wgRevokeSummary
	var subscriptionState string
	var ruleChangeGroup string
	var fallbackBefore []string
	var peerExitBefore *peerExitSummary
	var peerExitPolicy string
	for _, id := range order {
		row := hostPreview{ID: id}
		target, _ := c.lookupHost(id)
		if err := c.rpc(ctx, target, p.Kind+".preview", out.args, &row); err != nil {
			return out, fmt.Errorf("%s: %w", id, err)
		}
		row.ID = id
		if row.Revision == "" || len(row.Revision) > 160 {
			return out, errRPC
		}
		if p.Kind == "wg.revoke" {
			summary, err := revokeSummary(row.Summary, out.args)
			if err != nil {
				return out, err
			}
			if *summary.Present {
				if revoked != nil && !slices.Equal(revoked.Allowed, summary.Allowed) {
					return out, errors.New("Адреса выбранного клиента различаются на узлах пары")
				}
				revoked = &summary
			}
			row.Summary, _ = json.Marshal(summary)
		}
		if p.Kind == "mihomo.subscription" {
			if len(order) == 2 {
				if !subscriptionStatePattern.MatchString(row.SubscriptionState) {
					return out, errRPC
				}
				if subscriptionState != "" && subscriptionState != row.SubscriptionState {
					return out, errors.New("Состояние подписок различается на узлах пары")
				}
				subscriptionState = row.SubscriptionState
			}
			var summary struct {
				Name              string   `json:"name,omitempty"`
				Action            string   `json:"action"`
				Route             string   `json:"route"`
				SubscriptionCount int      `json:"subscription_count"`
				Group             string   `json:"group,omitempty"`
				ExitLabel         string   `json:"exit_label,omitempty"`
				Automatic         bool     `json:"automatic,omitempty"`
				FailoverOrder     []string `json:"failover_order,omitempty"`
			}
			if err := json.Unmarshal(row.Summary, &summary); err != nil {
				return out, errRPC
			}
			summary.Name, summary.Action = p.Name, p.Action
			if summary.Route != "vpn" && summary.Route != "direct" {
				return out, errRPC
			}
			if (p.Automatic || p.Action == "automatic") && !summary.Automatic {
				return out, errRPC
			}
			if summary.Automatic {
				if summary.Group != "NX-VPN" && summary.Group != "DIRECT" || len(summary.FailoverOrder) != summary.SubscriptionCount || len(summary.FailoverOrder) > 3 {
					return out, errRPC
				}
				seen := make(map[string]bool, len(summary.FailoverOrder))
				for _, name := range summary.FailoverOrder {
					if !subscriptionName.MatchString(name) || seen[name] {
						return out, errRPC
					}
					seen[name] = true
				}
			} else {
				summary.FailoverOrder = nil
			}
			switch p.Action {
			case "select":
				if summary.Group != p.Group || !subscriptionExitLabelPattern.MatchString(summary.ExitLabel) {
					return out, errRPC
				}
			case "fallback":
				if summary.Group != p.Group || summary.ExitLabel != "PROXY" {
					return out, errRPC
				}
			default:
				summary.ExitLabel = ""
				if !summary.Automatic {
					summary.Group = ""
				}
			}
			row.Summary, _ = json.Marshal(summary)
		}
		if p.Kind == "mihomo.peer_exit" {
			var summary peerExitSummary
			if json.Unmarshal(row.Summary, &summary) != nil || summary.Interface != p.Interface ||
				summary.After != *p.PeerExit || summary.AffectedRules < 1 || !subscriptionStatePattern.MatchString(row.SubscriptionState) ||
				(summary.Before != "" && !safeMihomoMember(summary.Before)) {
				return out, errRPC
			}
			addresses, err := prefixes(summary.Addresses, 16, true)
			if err != nil || !slices.Equal(addresses, summary.Addresses) {
				return out, errRPC
			}
			if peerExitBefore != nil && (!slices.Equal(addresses, peerExitBefore.Addresses) ||
				summary.Before != peerExitBefore.Before || summary.AffectedRules != peerExitBefore.AffectedRules ||
				row.SubscriptionState != peerExitPolicy) {
				return out, errors.New("Адреса клиента, прежний выход или набор общих правил различаются на узлах пары")
			}
			peerExitBefore, peerExitPolicy = &summary, row.SubscriptionState
			row.Summary, _ = json.Marshal(summary)
		}
		if p.Kind == "mihomo.fallback" {
			var summary mihomoFallbackSummary
			if json.Unmarshal(row.Summary, &summary) != nil || summary.Group != p.Group ||
				!validMihomoMembers(summary.Before) || !slices.Equal(summary.After, p.Members) {
				return out, errRPC
			}
			if fallbackBefore != nil && !slices.Equal(summary.Before, fallbackBefore) {
				return out, errors.New("Текущий порядок выходов различается на узлах пары")
			}
			fallbackBefore = summary.Before
			row.Summary, _ = json.Marshal(summary)
		}
		if p.Kind == "mihomo.domain" || p.Kind == "mihomo.provider" {
			var summary mihomoRuleChangeSummary
			if json.Unmarshal(row.Summary, &summary) != nil || summary.Provider != p.Provider ||
				summary.Rule != expectedRule || !subscriptionGroupPattern.MatchString(summary.Group) ||
				strings.TrimSpace(summary.Group) != summary.Group || len(summary.Removed) != 0 ||
				len(summary.Added) > 1 || (len(summary.Added) == 1 && summary.Added[0] != expectedRule) {
				return out, errRPC
			}
			if p.Kind == "mihomo.provider" && (summary.Group != p.Group || summary.Position <= 0 ||
				summary.FakeIP == nil || *summary.FakeIP != p.FakeIP) {
				return out, errRPC
			}
			if ruleChangeGroup != "" && summary.Group != ruleChangeGroup {
				return out, errors.New("Список правил направлен в разные группы на узлах пары")
			}
			ruleChangeGroup = summary.Group
			row.Summary, _ = json.Marshal(summary)
		}
		row.SubscriptionState = ""
		out.Hosts = append(out.Hosts, row)
	}
	if p.Kind == "wg.revoke" && revoked == nil {
		return out, errors.New("Профиль отсутствует на выбранных APU")
	}
	if revoked != nil && revoked.Name != "" {
		out.Summary = "Отозвать профиль WireGuard " + revoked.Name
	}
	out.ID = rand.Text()
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, old := range c.plans {
		if old.expires.Before(time.Now()) {
			delete(c.plans, id)
		}
	}
	if len(c.plans) >= 64 {
		return out, errors.New("Слишком много неподтверждённых операций")
	}
	c.plans[out.ID] = out
	planID := out.ID
	time.AfterFunc(time.Until(out.expires), func() {
		c.mu.Lock()
		delete(c.plans, planID)
		c.mu.Unlock()
	})
	return out, nil
}

type profileView struct {
	Config string `json:"config"`
	QR     string `json:"qr"`
}

type applyView struct {
	jobView
	Profile *profileView `json:"profile,omitempty"`
}

func (c *controller) verifyOrder(ctx context.Context, p draftPlan) error {
	if p.active == "" {
		pair := c.clusterConfig()
		if (p.kind == "wg.peer" || p.kind == "wg.revoke" || p.kind == "gateway" || p.kind == "mihomo.peer_exit") && len(p.Hosts) == 1 && p.args["interface"] == pair.Interface && slices.Contains(pair.Hosts, p.Hosts[0].ID) {
			return errors.New("Интерфейс подключён к кластеру. Создайте новый предпросмотр для пары")
		}
		return nil
	}
	_, active, server, _, err := c.clusterOrder(ctx, []string{p.Hosts[0].ID, p.Hosts[1].ID}, "")
	if err != nil {
		return err
	}
	if active != p.active || (p.server != "" && server != p.server) {
		return errors.New("Роль APU или серверный ключ изменились. Создайте новый предпросмотр")
	}
	if c.vipWriteAddress() != "" && !c.isLocalLeader(active) {
		return errors.New("Этот узел больше не владеет VIP. Создайте новый предпросмотр")
	}
	return nil
}

func (c *controller) rollbackReceipts(row *job, attempt string) bool {
	original := slices.Clone(row.Receipts)
	for i := len(original) - 1; i >= 0; i-- {
		item := original[i]
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		var result map[string]any
		op, _, _ := strings.Cut(row.Kind, ".")
		target, _ := c.lookupHost(item.Host)
		err := c.rpc(ctx, target, op+".rollback", map[string]any{"token": item.Token}, &result)
		cancel()
		if err == nil {
			row.Receipts = slices.DeleteFunc(row.Receipts, func(r receipt) bool { return r == item })
			if attempt != "" && c.checkpointJob(*row, attempt) != nil {
				return false
			}
		}
	}
	return len(row.Receipts) == 0
}

func (c *controller) apply(id string) (applyView, error) {
	if !c.writes.TryLock() {
		return applyView{}, errBusy
	}
	defer c.writes.Unlock()
	if c.readOnly() {
		return applyView{}, errors.New("Аддон работает в режиме чтения")
	}
	c.mu.Lock()
	p, ok := c.plans[id]
	delete(c.plans, id)
	c.mu.Unlock()
	if !ok || p.expires.Before(time.Now()) {
		return applyView{}, errors.New("Предпросмотр устарел или уже был применён")
	}
	leaderCtx, stopLeaderCheck := context.WithTimeout(context.Background(), 8*time.Second)
	err := c.verifyVIPLeader(leaderCtx)
	stopLeaderCheck()
	if err != nil {
		return applyView{}, err
	}
	row := job{jobView: jobView{ID: id, Kind: p.kind, Status: "applying", CreatedAt: time.Now(), Summary: p.Summary}}
	row.Interface, _ = p.args["interface"].(string)
	row.Revisions = make(map[string]string, len(p.Hosts))
	for _, h := range p.Hosts {
		row.Revisions[h.ID] = h.Revision
	}
	attempt, err := c.beginJob(row)
	if err != nil {
		return applyView{}, fmt.Errorf("Не удалось открыть операцию в журнале: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	var applyErr error
	var unknown bool
	var subscriptionState string
	for _, h := range p.Hosts {
		if err := c.verifyOrder(ctx, p); err != nil {
			applyErr = err
			break
		}
		p.args["revision"] = h.Revision
		var reply struct {
			Token             string `json:"token"`
			SubscriptionState string `json:"state_fingerprint"`
		}
		target, _ := c.lookupHost(h.ID)
		if err := c.rpc(ctx, target, p.kind+".apply", p.args, &reply); err != nil {
			applyErr = fmt.Errorf("%s: %w", h.ID, err)
			unknown = errors.Is(err, errRPC)
			var recovery uncertainAgentResult
			if errors.As(err, &recovery) && recovery.token != "" {
				row.Receipts = append(row.Receipts, receipt{h.ID, recovery.token})
				_ = c.checkpointJob(row, attempt)
			}
			break
		}
		if reply.Token != "" {
			row.Receipts = append(row.Receipts, receipt{h.ID, reply.Token})
			if err := c.checkpointJob(row, attempt); err != nil {
				applyErr = errors.New("Не удалось записать подтверждение. Выполнен запрос на откат")
				break
			}
		}
		if p.kind == "wg.revoke" {
			summary, err := revokeSummary(h.Summary, p.args)
			if err != nil || *summary.Present != (reply.Token != "") {
				applyErr = errors.New("Не удалось подтвердить отзыв профиля WireGuard")
				unknown = true
				break
			}
		}
		if p.kind == "mihomo.peer_exit" {
			var summary peerExitSummary
			if json.Unmarshal(h.Summary, &summary) != nil {
				applyErr, unknown = errRPC, true
				break
			}
			if (summary.Before != summary.After) != (reply.Token != "") {
				applyErr = errors.New("Узел не подтвердил ожидаемое закрепление VPN-выхода")
				unknown = reply.Token == ""
				break
			}
		}
		if p.kind == "mihomo.fallback" {
			var summary mihomoFallbackSummary
			if json.Unmarshal(h.Summary, &summary) != nil {
				applyErr, unknown = errRPC, true
				break
			}
			if (!slices.Equal(summary.Before, summary.After)) != (reply.Token != "") {
				applyErr = errors.New("Узел не подтвердил ожидаемое изменение порядка выходов")
				unknown = reply.Token == ""
				break
			}
		}
		if p.kind == "mihomo.domain" || p.kind == "mihomo.provider" {
			var summary mihomoRuleChangeSummary
			if json.Unmarshal(h.Summary, &summary) != nil {
				applyErr, unknown = errRPC, true
				break
			}
			wantReceipt := p.kind == "mihomo.provider" || len(summary.Added) != 0
			if wantReceipt != (reply.Token != "") {
				applyErr = errors.New("Узел не подтвердил ожидаемое изменение правил Mihomo")
				unknown = reply.Token == ""
				break
			}
		}
		if p.kind == "mihomo.subscription" && len(p.Hosts) == 2 {
			if !subscriptionStatePattern.MatchString(reply.SubscriptionState) || (subscriptionState != "" && subscriptionState != reply.SubscriptionState) {
				applyErr = errors.New("Узлы получили разные результаты обновления подписок")
				break
			}
			subscriptionState = reply.SubscriptionState
		}
	}
	if applyErr == nil {
		applyErr = c.verifyOrder(ctx, p)
	}
	if applyErr != nil {
		row.Status, row.Detail = "failed", applyErr.Error()
		if len(row.Receipts) > 0 {
			// Keep the claimed phase until the last rollback receipt has
			// been persisted. A terminal status releases or blocks writers.
			row.Status = "applying"
			if c.rollbackReceipts(&row, attempt) {
				row.Status = "rolled_back"
			} else {
				row.Status = "rollback_failed"
			}
		}
		if unknown {
			row.Status = "unknown"
		}
	} else {
		row.Status = "done"
	}
	row.Rollbackable = len(row.Receipts) > 0 && (row.Status == "done" || row.Status == "rollback_failed")
	if err := c.checkpointJob(row, attempt); err != nil {
		return applyView{}, errors.New("Результат не удалось записать в журнал. Проверьте инвентарь")
	}
	result := applyView{jobView: row.jobView}
	if applyErr == nil && p.config != "" {
		result.Profile = &profileView{Config: p.config, QR: p.qr}
	}
	return result, nil
}

func (c *controller) rollback(id string) (jobView, error) {
	if !c.writes.TryLock() {
		return jobView{}, errBusy
	}
	defer c.writes.Unlock()
	if c.readOnly() {
		return jobView{}, errors.New("Аддон работает в режиме чтения")
	}
	leaderCtx, stopLeaderCheck := context.WithTimeout(context.Background(), 8*time.Second)
	err := c.verifyVIPLeader(leaderCtx)
	stopLeaderCheck()
	if err != nil {
		return jobView{}, err
	}
	row, ok := c.rollbackJob(id)
	if !ok || !row.Rollbackable {
		return jobView{}, errors.New("Откат этой операции недоступен")
	}
	if c.enrolled.Load() != nil && (strings.HasPrefix(row.Kind, "wg.") || row.Kind == "gateway") {
		pair := c.clusterConfig()
		if row.Interface == "" || row.Interface == pair.Interface {
			_, primary := row.Revisions[pair.Hosts[0]]
			_, standby := row.Revisions[pair.Hosts[1]]
			if primary != standby {
				return jobView{}, errors.New("Откат на одном узле нарушит синхронизацию WireGuard в кластере")
			}
		}
	}
	if row.Kind == "wg.interface" {
		for _, item := range row.Receipts {
			target, _ := c.lookupHost(item.Host)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			var state gatewaySnapshot
			err := c.rpc(ctx, target, "gateway.inventory", nil, &state)
			cancel()
			if err != nil && err.Error() != "operation is not supported" {
				return jobView{}, errors.New("Не удалось проверить, используется ли интерфейс шлюзом Mihomo")
			}
			if state.Interface != "" && (row.Interface == "" || state.Interface == row.Interface) {
				return jobView{}, errors.New("Сначала отключите шлюз Mihomo для этого интерфейса через журнал операций")
			}
		}
	}
	row.Status, row.Rollbackable = "rolling_back", false
	attempt, err := c.beginJob(row)
	if err != nil {
		return jobView{}, fmt.Errorf("Не удалось открыть откат в журнале: %w", err)
	}
	if c.rollbackReceipts(&row, attempt) {
		row.Status, row.Detail = "rolled_back", ""
	} else {
		row.Status, row.Detail, row.Rollbackable = "rollback_failed", "Не все хосты подтвердили откат", true
	}
	if err := c.checkpointJob(row, attempt); err != nil {
		return jobView{}, errors.New("Результат отката не удалось записать в журнал")
	}
	return row.jobView, nil
}
