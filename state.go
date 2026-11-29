package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

type receipt struct {
	Host  string `json:"host"`
	Token string `json:"token"`
}

type jobView struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	Summary      string    `json:"summary"`
	Detail       string    `json:"detail,omitempty"`
	Rollbackable bool      `json:"rollbackable"`
}

type job struct {
	jobView
	Interface string            `json:"interface,omitempty"`
	Revisions map[string]string `json:"revisions,omitempty"`
	Receipts  []receipt         `json:"receipts,omitempty"`
}

type journal struct {
	mu   sync.Mutex
	path string
	data []job
}

func openJournal(dir string) (*journal, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("controller state directory must be private")
	}
	j := &journal{path: filepath.Join(dir, "jobs.json")}
	info, err = os.Lstat(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return j, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 8<<20 {
		return nil, errors.New("invalid job journal")
	}
	raw, err := os.ReadFile(j.path)
	if err != nil || json.Unmarshal(raw, &j.data) != nil {
		return nil, errors.New("cannot read job journal")
	}
	for i := range j.data {
		if j.data[i].Status == "applying" || j.data[i].Status == "rolling_back" {
			j.data[i].Status = "unknown"
			j.data[i].Rollbackable = false
			j.data[i].Detail = "Контроллер остановился до подтверждения результата"
		}
	}
	return j, j.persist(j.data)
}

func (j *journal) persist(value []job) error {
	f, err := os.CreateTemp(filepath.Dir(j.path), ".jobs-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = json.NewEncoder(f).Encode(value); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), j.path)
}

func (j *journal) save(row job) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	row.Receipts = slices.Clone(row.Receipts)
	value := slices.Clone(j.data)
	index := slices.IndexFunc(value, func(old job) bool { return old.ID == row.ID })
	if index == -1 {
		if len(value) >= 1000 {
			return errors.New("job journal is full")
		}
		value = append(value, row)
	} else {
		value[index] = row
	}
	if err := j.persist(value); err != nil {
		return err
	}
	j.data = value
	return nil
}

func (j *journal) views() []jobView {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]jobView, 0, len(j.data))
	for i := len(j.data) - 1; i >= 0; i-- {
		out = append(out, j.data[i].jobView)
	}
	return out
}

func (j *journal) get(id string) (job, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, row := range j.data {
		if row.ID == id {
			row.Receipts = slices.Clone(row.Receipts)
			return row, true
		}
	}
	return job{}, false
}
