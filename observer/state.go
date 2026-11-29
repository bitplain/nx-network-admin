package observer

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	stateVersion     = 1
	maxRecentEvents  = 64
	maxSendAttempts  = 5
	minSendSpacing   = 2 * time.Second
	initialRetryWait = 15 * time.Second
)

// Event is the operator-visible record of a transition observed on this node.
type Event struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"`
	Message  string    `json:"message"`
	At       time.Time `json:"at"`
	Delivery string    `json:"delivery,omitempty"`
}

type exitStatus struct {
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	DelayMS   *int      `json:"delay_ms,omitempty"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
}

type exitState struct {
	exitStatus
	Stable string `json:"stable"`
	Failed int    `json:"failed"`
	Passed int    `json:"passed"`
}

type eventState struct {
	Event
	Attempts int       `json:"attempts,omitempty"`
	RetryAt  time.Time `json:"retry_at,omitzero"`
}

type observerState struct {
	Version      int          `json:"version"`
	Node         string       `json:"node"`
	VIP          string       `json:"vip"`
	StableVIP    string       `json:"stable_vip"`
	VIPOwner     string       `json:"vip_owner"`
	CheckedAt    time.Time    `json:"checked_at"`
	Exits        []exitState  `json:"exits"`
	Events       []eventState `json:"events"`
	DeliverAfter time.Time    `json:"deliver_after,omitzero"`
}

func newState(cfg config) *observerState {
	s := &observerState{
		Version:  stateVersion,
		Node:     cfg.Node,
		VIP:      cfg.VIP,
		VIPOwner: "unknown",
		Exits:    make([]exitState, len(cfg.Exits)),
		Events:   make([]eventState, 0),
	}
	for index, name := range cfg.Exits {
		s.Exits[index] = exitState{exitStatus: exitStatus{Name: name, Status: "unknown"}}
	}
	return s
}

func loadState(cfg config) (*observerState, error) {
	s := newState(cfg)
	raw, err := readPrivateFile(filepath.Join(cfg.StateDir, "state.json"), 128*1024)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read observer state: %w", err)
	}
	var stored observerState
	if err := json.Unmarshal(raw, &stored); err != nil || stored.Version != stateVersion {
		return nil, errors.New("invalid observer state file")
	}
	if stored.Node != cfg.Node || stored.VIP != cfg.VIP {
		return s, nil
	}
	s.StableVIP, s.VIPOwner, s.CheckedAt = stored.StableVIP, stored.VIPOwner, stored.CheckedAt
	s.DeliverAfter = stored.DeliverAfter
	s.Events = append(s.Events, stored.Events[max(0, len(stored.Events)-maxRecentEvents):]...)
	for i := range s.Events {
		event := &s.Events[i]
		if event.Delivery == "pending" && (event.Attempts >= maxSendAttempts || cfg.telegramToken == "") {
			event.Delivery = "failed"
		}
	}
	oldExits := make(map[string]exitState, len(stored.Exits))
	for _, exit := range stored.Exits {
		oldExits[exit.Name] = exit
	}
	for i, exit := range s.Exits {
		if saved, ok := oldExits[exit.Name]; ok {
			s.Exits[i] = saved
		}
	}
	return s, nil
}

func (s *observerState) observeVIP(owner string, now time.Time, telegram bool) bool {
	s.VIPOwner = owner
	s.CheckedAt = now
	if owner == "unknown" || owner == s.StableVIP {
		return false
	}
	if s.StableVIP == "not_local" && owner == "local" {
		s.addEvent("vip_acquired", fmt.Sprintf("%s принял VIP %s", s.Node, s.VIP), now, telegram)
	}
	if s.StableVIP == "local" && owner == "not_local" {
		s.addEvent("vip_lost", fmt.Sprintf("%s больше не держит VIP %s", s.Node, s.VIP), now, false)
	}
	s.StableVIP = owner
	return true
}

func (s *observerState) observeExits(results []probeResult, now time.Time, telegram bool) {
	for i, result := range results {
		exit := &s.Exits[i]
		exit.observe(result, now)
		if exit.Stable == "down" && exit.Failed == 3 {
			s.addEvent("exit_down", fmt.Sprintf("%s: VPN-выход «%s» недоступен", s.Node, exit.Name), now, telegram)
		}
		if exit.Stable == "up" && exit.Passed == 2 {
			s.addEvent("exit_recovered", fmt.Sprintf("%s: VPN-выход «%s» восстановился", s.Node, exit.Name), now, telegram)
		}
	}
}

func (e *exitState) observe(result probeResult, now time.Time) {
	e.CheckedAt = result.CheckedAt
	if e.CheckedAt.IsZero() {
		e.CheckedAt = now
	}
	e.DelayMS = nil
	switch result.Status {
	case "up":
		e.Failed = 0
		if e.Stable == "down" && e.Passed < 2 {
			e.Passed++
		} else {
			e.Passed = 0
		}
		if e.Stable == "" || e.Passed == 2 {
			e.Stable = "up"
		}
		if e.Stable == "up" {
			e.DelayMS = &result.DelayMS
		}
	case "down":
		e.Passed = 0
		if e.Stable != "down" && e.Failed < 3 {
			e.Failed++
		} else {
			e.Failed = 0
		}
		if e.Failed == 3 {
			e.Stable = "down"
		}
	default:
		e.Failed, e.Passed = 0, 0
		e.Status = "unknown"
		return
	}
	e.Status = e.Stable
	if e.Status == "" {
		e.Status = "unknown"
	}
}

func (s *observerState) addEvent(kind, message string, now time.Time, telegram bool) {
	event := eventState{Event: Event{ID: rand.Text(), Kind: kind, Message: message, At: now}}
	if telegram {
		event.Delivery = "pending"
	}
	s.Events = append(s.Events, event)
	if len(s.Events) > maxRecentEvents {
		s.Events = s.Events[len(s.Events)-maxRecentEvents:]
	}
}

func (s *observerState) reserveDelivery(now time.Time) *Event {
	if now.Before(s.DeliverAfter) {
		return nil
	}
	for i := range s.Events {
		event := &s.Events[i]
		if event.Delivery != "pending" || event.Attempts >= maxSendAttempts || now.Before(event.RetryAt) {
			continue
		}
		event.Attempts++
		event.RetryAt = now.Add(initialRetryWait << (event.Attempts - 1))
		s.DeliverAfter = now.Add(minSendSpacing)
		snapshot := event.Event
		return &snapshot
	}
	return nil
}

func (s *observerState) finishDelivery(result deliveryResult, now time.Time) {
	if result.RetryAfter > 0 {
		s.DeliverAfter = maxTime(s.DeliverAfter, now.Add(result.RetryAfter))
	}
	for i := range s.Events {
		event := &s.Events[i]
		if result.ID != event.ID {
			continue
		}
		switch {
		case result.Sent:
			event.Delivery = "sent"
		case event.Attempts >= maxSendAttempts:
			event.Delivery = "failed"
		default:
			event.RetryAt = maxTime(event.RetryAt, s.DeliverAfter)
		}
		return
	}
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (s *observerState) persist(dir string) error {
	if err := s.save(dir); err != nil {
		return err
	}
	return s.publish(dir)
}

func (s *observerState) save(dir string) error {
	return writeJSON(dir, "state.json", s, true)
}

func (s *observerState) publish(dir string) error {
	status := struct {
		Node      string       `json:"node"`
		VIP       string       `json:"vip"`
		VIPOwner  string       `json:"vip_owner"`
		CheckedAt time.Time    `json:"checked_at"`
		Exits     []exitStatus `json:"exits"`
		Events    []Event      `json:"events"`
	}{s.Node, s.VIP, s.VIPOwner, s.CheckedAt, make([]exitStatus, len(s.Exits)), make([]Event, len(s.Events))}
	for i, exit := range s.Exits {
		status.Exits[i] = exit.exitStatus
	}
	for i, event := range s.Events {
		status.Events[i] = event.Event
	}
	return writeJSON(dir, "status.json", status, false)
}

func writeJSON(dir, filename string, value any, durable bool) error {
	file, err := os.CreateTemp(dir, "."+filename+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	writeErr := json.NewEncoder(file).Encode(value)
	if writeErr == nil && durable {
		writeErr = file.Sync()
	}
	if err := file.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if writeErr != nil {
		return writeErr
	}
	if err := os.Rename(file.Name(), filepath.Join(dir, filename)); err != nil || !durable {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
