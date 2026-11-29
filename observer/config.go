package observer

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const (
	defaultStateDir = "/var/lib/nx-network-observer"
	defaultProbeURL = "https://www.gstatic.com/generate_204"
	maxExits        = 32
)

var (
	nodePattern     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)
	botTokenPattern = regexp.MustCompile(`^[0-9]{1,20}:[a-zA-Z0-9_-]{1,128}$`)
	chatNamePattern = regexp.MustCompile(`^@[a-zA-Z0-9_]{1,32}$`)
)

type config struct {
	Node                 string          `json:"node"`
	VIP                  string          `json:"vip"`
	MihomoAddress        string          `json:"mihomo_address"`
	MihomoSecretFile     string          `json:"mihomo_secret_file"`
	Exits                []string        `json:"exits"`
	ProbeURL             string          `json:"probe_url"`
	TelegramTokenFile    string          `json:"telegram_token_file"`
	TelegramChatID       json.RawMessage `json:"telegram_chat_id"`
	StateDir             string          `json:"state_dir"`
	VIPIntervalSeconds   int             `json:"vip_interval_seconds"`
	ProbeIntervalSeconds int             `json:"probe_interval_seconds"`

	vip           netip.Addr
	mihomoSecret  string
	telegramToken string
	chatID        string
}

// ValidateConfig validates the private configuration and credentials without starting the observer.
func ValidateConfig(configPath string) error {
	_, err := loadConfig(configPath)
	return err
}

func loadConfig(path string) (config, error) {
	var cfg config
	raw, err := readPrivateFile(path, 32768)
	if err != nil {
		return cfg, fmt.Errorf("cannot read observer configuration: %w", err)
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil || decoder.Decode(new(any)) != io.EOF {
		return cfg, errors.New("invalid observer configuration JSON")
	}
	if !nodePattern.MatchString(cfg.Node) {
		return cfg, errors.New("invalid observer node identifier")
	}
	if cfg.VIP != "" {
		vip, err := netip.ParseAddr(cfg.VIP)
		vip = vip.Unmap()
		if err != nil || vip.Zone() != "" || vip.IsUnspecified() || vip.IsMulticast() || vip.IsLoopback() {
			return cfg, errors.New("invalid observer VIP")
		}
		cfg.vip = vip
		cfg.VIP = vip.String()
	}
	if cfg.MihomoAddress, err = mihomoURL(cfg.MihomoAddress); err != nil {
		return cfg, err
	}
	if !validExitNames(cfg.Exits) {
		return cfg, fmt.Errorf("exits must contain 1 to %d distinct display-safe Mihomo proxy names", maxExits)
	}
	if cfg.ProbeURL == "" {
		cfg.ProbeURL = defaultProbeURL
	}
	probeURL, err := url.Parse(cfg.ProbeURL)
	if err != nil || len(cfg.ProbeURL) > 1024 || probeURL.Scheme != "https" || probeURL.Hostname() == "" ||
		probeURL.User != nil || probeURL.RawQuery != "" || probeURL.ForceQuery || strings.Contains(cfg.ProbeURL, "#") {
		return cfg, errors.New("probe_url must be an HTTPS URL without credentials, query, or fragment")
	}
	if cfg.StateDir == "" {
		cfg.StateDir = defaultStateDir
	}
	if !filepath.IsAbs(cfg.StateDir) || filepath.Clean(cfg.StateDir) == string(filepath.Separator) {
		return cfg, errors.New("state_dir must be an absolute non-root path")
	}
	cfg.StateDir = filepath.Clean(cfg.StateDir)
	if cfg.VIPIntervalSeconds == 0 {
		cfg.VIPIntervalSeconds = 2
	}
	if cfg.ProbeIntervalSeconds == 0 {
		cfg.ProbeIntervalSeconds = 30
	}
	if cfg.VIPIntervalSeconds < 1 || cfg.VIPIntervalSeconds > 10 || cfg.ProbeIntervalSeconds < 5 || cfg.ProbeIntervalSeconds > 60 {
		return cfg, errors.New("observer intervals must be 1 to 10 seconds for VIP and 5 to 60 seconds for exit probes")
	}
	if cfg.mihomoSecret, err = readSecret(cfg.MihomoSecretFile); err != nil {
		return cfg, fmt.Errorf("cannot read Mihomo bearer credential: %w", err)
	}
	if cfg.TelegramTokenFile == "" && len(cfg.TelegramChatID) == 0 {
		return cfg, nil
	}
	if cfg.chatID, err = parseChatID(cfg.TelegramChatID); err != nil {
		return cfg, err
	}
	if cfg.telegramToken, err = readSecret(cfg.TelegramTokenFile); err != nil || !botTokenPattern.MatchString(cfg.telegramToken) {
		return cfg, errors.New("telegram_token_file must contain a valid token in a private file")
	}
	return cfg, nil
}

func mihomoURL(address string) (string, error) {
	address = strings.TrimPrefix(address, "http://")
	host, port, err := net.SplitHostPort(address)
	ip, ipErr := netip.ParseAddr(host)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || ipErr != nil || !ip.Unmap().IsLoopback() || ip.Zone() != "" || portErr != nil || portNumber == 0 {
		return "", errors.New("mihomo_address must be a literal loopback IP with an HTTP port")
	}
	return "http://" + net.JoinHostPort(ip.String(), strconv.FormatUint(portNumber, 10)), nil
}

func validExitNames(names []string) bool {
	if len(names) < 1 || len(names) > maxExits {
		return false
	}
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if len(name) == 0 || len(name) > 150 || strings.TrimSpace(name) != name || seen[name] || name == "." || name == ".." ||
			strings.Contains(name, "://") || strings.ContainsAny(name, "?#\\") || botTokenPattern.MatchString(name) ||
			strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return false
		}
		seen[name] = true
	}
	return true
}

func parseChatID(raw json.RawMessage) (string, error) {
	chatID := string(raw)
	if strings.HasPrefix(chatID, `"`) {
		if err := json.Unmarshal(raw, &chatID); err != nil {
			return "", errors.New("invalid telegram_chat_id")
		}
	}
	if chatNamePattern.MatchString(chatID) {
		return chatID, nil
	}
	id, err := strconv.ParseInt(chatID, 10, 64)
	if err != nil || id == 0 {
		return "", errors.New("Telegram requires telegram_token_file and a valid telegram_chat_id")
	}
	return strconv.FormatInt(id, 10), nil
}

func readSecret(path string) (string, error) {
	raw, err := readPrivateFile(path, 4096)
	if err != nil {
		return "", err
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" || strings.ContainsFunc(secret, unicode.IsSpace) || strings.ContainsFunc(secret, unicode.IsControl) {
		return "", errors.New("expected a single nonempty credential")
	}
	return secret, nil
}

func readPrivateFile(path string, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("expected an absolute private file path")
	}
	metadata, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, os.ErrNotExist
	}
	if err != nil || !metadata.Mode().IsRegular() || metadata.Mode().Perm()&0027 != 0 || metadata.Size() > maxBytes {
		return nil, errors.New("expected a bounded regular file with permissions no broader than 0640")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("private file could not be opened")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, errors.New("private file could not be read within its size limit")
	}
	return raw, nil
}
