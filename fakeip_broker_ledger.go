package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

const (
	fakeIPFirst       = (1 << 14) + 4 // 198.18.64.4, after the standalone pool
	fakeIPHalf        = 1 << 15
	fakeIPLast        = 65534
	fakeIPLedgerLimit = 32 << 20
	fakeIPMessageMax  = 4096
)

type fakeIPAlias struct {
	IP   netip.Addr `json:"ip"`
	Host string     `json:"host"`
}

func fakeIPIndex(addr netip.Addr) (int, bool) {
	if !addr.Is4() {
		return 0, false
	}
	raw := addr.As4()
	index := int(raw[2])*256 + int(raw[3])
	return index, raw[0] == 198 && raw[1] == 18 && index >= fakeIPFirst && index <= fakeIPLast
}

func fakeIPAt(index int) netip.Addr {
	return netip.AddrFrom4([4]byte{198, 18, byte(index >> 8), byte(index)})
}

func validFakeIPHost(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validateFakeIPDir(path string, disallow os.FileMode) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || meta.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&disallow != 0 {
		return errors.New("unexpected Fake-IP directory ownership or mode")
	}
	return nil
}

type fakeIPLedger struct {
	mu      sync.Mutex
	file    *os.File
	byIP    map[netip.Addr]string
	byHost  map[string]netip.Addr
	next    int
	slot    int
	faulted bool
}

func openFakeIPLedger(dir string, slot int) (*fakeIPLedger, error) {
	if slot != 0 && slot != 1 {
		return nil, errors.New("invalid Fake-IP allocation slot")
	}
	if err := validateFakeIPDir(dir, 0077); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "aliases.jsonl")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			_ = f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || meta.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 || info.Size() > fakeIPLedgerLimit {
		return nil, errors.New("invalid Fake-IP ledger ownership, mode or size")
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.New("Fake-IP ledger is already in use")
	}
	directory, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	err = directory.Sync()
	_ = directory.Close()
	if err != nil {
		return nil, err
	}
	l := &fakeIPLedger{file: f, slot: slot, next: max(fakeIPFirst, slot*fakeIPHalf),
		byIP: make(map[netip.Addr]string), byHost: make(map[string]netip.Addr)}
	r := bufio.NewReaderSize(io.LimitReader(f, fakeIPLedgerLimit+1), fakeIPMessageMax)
	for {
		line, err := r.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		var row fakeIPAlias
		if err != nil || decodeFakeIPJSON(line, &row) != nil || l.checkAlias(row) != nil {
			return nil, errors.New("invalid Fake-IP ledger record")
		}
		l.record(row)
	}
	ready = true
	return l, nil
}

func decodeFakeIPJSON(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("unexpected Fake-IP JSON data")
	}
	return nil
}

func (l *fakeIPLedger) checkAlias(row fakeIPAlias) error {
	if _, ok := fakeIPIndex(row.IP); !ok || !validFakeIPHost(row.Host) {
		return errors.New("invalid Fake-IP alias")
	}
	if old, ok := l.byIP[row.IP]; ok && old != row.Host {
		return errors.New("Fake-IP alias belongs to another name")
	}
	return nil
}

func (l *fakeIPLedger) record(row fakeIPAlias) {
	l.byIP[row.IP] = row.Host
	if old, ok := l.byHost[row.Host]; !ok || row.IP.Less(old) {
		l.byHost[row.Host] = row.IP
	}
	if index, _ := fakeIPIndex(row.IP); index/fakeIPHalf == l.slot {
		l.next = max(l.next, index+1)
	}
}

func (l *fakeIPLedger) append(row fakeIPAlias) error {
	if l.faulted {
		return errors.New("Fake-IP ledger requires recovery")
	}
	if err := l.checkAlias(row); err != nil {
		return err
	}
	if _, exists := l.byIP[row.IP]; exists {
		return nil
	}
	data, err := json.Marshal(row)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if n, err := l.file.Write(data); err != nil || n != len(data) || l.file.Sync() != nil {
		l.faulted = true
		return errors.New("could not durably write Fake-IP alias")
	}
	l.record(row)
	return nil
}

func (l *fakeIPLedger) importAlias(row fakeIPAlias) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.append(row)
}

func (l *fakeIPLedger) find(ip netip.Addr) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	host, exists := l.byIP[ip]
	return host, exists
}

func (l *fakeIPLedger) allocate(host string, allowNew bool) (fakeIPAlias, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ip, found := l.byHost[host]; found {
		return fakeIPAlias{ip, host}, false, nil
	}
	if !allowNew {
		return fakeIPAlias{}, false, errors.New("only the VIP owner can allocate a new Fake-IP")
	}
	if l.next > fakeIPLast || l.next/fakeIPHalf != l.slot {
		return fakeIPAlias{}, false, errors.New("the local Fake-IP allocation range is exhausted")
	}
	row := fakeIPAlias{fakeIPAt(l.next), host}
	if err := l.append(row); err != nil {
		return fakeIPAlias{}, false, err
	}
	return row, true, nil
}
