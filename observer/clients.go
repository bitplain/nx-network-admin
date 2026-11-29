package observer

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	controllerTimeout = 7 * time.Second
	telegramTimeout   = 8 * time.Second
	telegramURL       = "https://api.telegram.org/bot"
)

func directClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
			TLSHandshakeTimeout: 4 * time.Second,
			IdleConnTimeout:     45 * time.Second,
			MaxIdleConnsPerHost: 8,
			ForceAttemptHTTP2:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

type mihomoClient struct {
	address  string
	secret   string
	probeURL string
	client   *http.Client
}

type probeResult struct {
	Name      string
	Status    string
	DelayMS   int
	CheckedAt time.Time
}

func (c mihomoClient) probe(ctx context.Context, name string) probeResult {
	result := probeResult{Name: name, Status: "unknown"}
	path := c.address + "/proxies/" + url.PathEscape(name)
	if !c.isIndividualProxy(ctx, path, name) {
		return result
	}
	query := url.Values{"url": {c.probeURL}, "timeout": {"5000"}, "expected": {"200-299"}}
	if c.probeURL == defaultProbeURL {
		query.Set("expected", "204")
	}
	var body struct {
		DelayMS int    `json:"delay"`
		Message string `json:"message"`
	}
	switch c.get(ctx, path+"/delay?"+query.Encode(), &body) {
	case http.StatusOK:
		if body.DelayMS > 0 && body.DelayMS <= 65535 {
			result.Status = "up"
			result.DelayMS = body.DelayMS
		}
	case http.StatusServiceUnavailable:
		if body.Message == "An error occurred in the delay test" {
			result.Status = "down"
		}
	case http.StatusGatewayTimeout:
		if body.Message == "Timeout" {
			result.Status = "down"
		}
	}
	return result
}

func (c mihomoClient) isIndividualProxy(ctx context.Context, path, name string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var info struct {
		Name string          `json:"name"`
		Type string          `json:"type"`
		All  json.RawMessage `json:"all"`
	}
	if c.get(ctx, path, &info) != http.StatusOK || info.Name != name || len(info.All) > 0 {
		return false
	}
	switch strings.ToLower(info.Type) {
	case "", "compatible", "direct", "pass", "reject", "rejectdrop", "selector", "urltest", "fallback", "loadbalance", "relay", "smart":
		return false
	default:
		return true
	}
}

func (c mihomoClient) get(ctx context.Context, address string, result any) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	response, err := c.client.Do(req)
	if err != nil {
		return 0
	}
	defer response.Body.Close()
	if !decodeResponse(response.Body, result) {
		return 0
	}
	return response.StatusCode
}

type telegramClient struct {
	token  string
	chatID string
	client *http.Client
}

type deliveryResult struct {
	ID         string
	Sent       bool
	RetryAfter time.Duration
}

func (c telegramClient) send(ctx context.Context, event Event) deliveryResult {
	result := deliveryResult{ID: event.ID}
	payload, err := json.Marshal(struct {
		ChatID string `json:"chat_id"`
		Text   string `json:"text"`
	}{c.chatID, event.Message})
	if err != nil {
		return result
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, telegramURL+c.token+"/sendMessage", bytes.NewReader(payload))
	if err != nil {
		return result
	}
	req.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(req)
	if err != nil {
		return result
	}
	defer response.Body.Close()
	var body struct {
		OK         bool `json:"ok"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if !decodeResponse(response.Body, &body) {
		return result
	}
	result.Sent = response.StatusCode == http.StatusOK && body.OK
	if response.StatusCode == http.StatusTooManyRequests && body.Parameters.RetryAfter > 0 {
		result.RetryAfter = time.Duration(min(body.Parameters.RetryAfter, 3600)) * time.Second
	}
	return result
}

func decodeResponse(body io.Reader, result any) bool {
	const maxResponse = 64 * 1024
	raw, err := io.ReadAll(io.LimitReader(body, maxResponse+1))
	return err == nil && len(raw) <= maxResponse && json.Unmarshal(raw, result) == nil
}
