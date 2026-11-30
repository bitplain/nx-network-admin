package main

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sort"
	"time"

	"net/http"
)

func (c *controller) vipWriteAddress() string {
	if e := c.enrolled.Load(); e != nil && e.Cluster.Mode == "adopt" && e.Cluster.AdminVIP {
		_, port, err := net.SplitHostPort(c.cfg.Listen)
		if err == nil {
			return net.JoinHostPort(e.Cluster.VIP, port)
		}
	}
	return c.cfg.VIPWriteAddress
}

func (c *controller) fromWritableVIP(r *http.Request) bool {
	vip := c.vipWriteAddress()
	if vip == "" || r.Header.Get(vipOriginHeader) != vip || r.Host != c.cfg.Listen {
		return false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	local, localErr := netip.ParseAddrPort(c.cfg.Listen)
	return err == nil && localErr == nil && peer.Addr().Unmap() == local.Addr().Unmap()
}

func (c *controller) isLocalLeader(id string) bool {
	h, ok := c.lookupHost(id)
	return ok && h.Transport == "local"
}

func (c *controller) verifyVIPLeader(ctx context.Context) error {
	if c.vipWriteAddress() == "" {
		return nil
	}
	pair := c.clusterConfig()
	_, active, _, _, err := c.clusterOrder(ctx, pair.Hosts, pair.Interface)
	if err != nil || !c.isLocalLeader(active) {
		return errors.New("Для изменений нужны оба узла и подтверждённый локальный владелец VIP")
	}
	return nil
}

func (c *controller) verifyVIPProposal(ctx context.Context, p proposal) error {
	if c.vipWriteAddress() == "" {
		return nil
	}
	switch p.Kind {
	case "wg.peer", "wg.revoke", "mihomo.peer_exit":
		if p.Interface != c.clusterConfig().Interface {
			return errors.New("Выберите интерфейс WireGuard подключённой пары")
		}
	case "mihomo.rules", "mihomo.domain", "mihomo.provider", "mihomo.subscription", "mihomo.fallback":
	default:
		return errors.New("Эта операция недоступна для готового кластера через VIP")
	}
	pair := c.clusterConfig()
	if len(pair.Hosts) != 2 || len(p.Hosts) != 2 ||
		!slices.Contains(p.Hosts, pair.Hosts[0]) || !slices.Contains(p.Hosts, pair.Hosts[1]) {
		return errors.New("Выберите оба узла пары")
	}
	return c.verifyVIPLeader(ctx)
}

// The fixed journal authority is independent of current VRRP ownership. Both
// nodes must be reachable for a write, so a partition cannot create two writers.
func (c *controller) clusterJournalRPC(ctx context.Context, name string, args map[string]any, reply any) error {
	ids := slices.Clone(c.clusterConfig().Hosts)
	if len(ids) != 2 {
		return errors.New("Не определён журнал подключённой пары")
	}
	sort.Strings(ids)
	h, ok := c.lookupHost(ids[0])
	if !ok {
		return errors.New("Узел журнала пары неизвестен")
	}
	limit, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	return c.rpc(limit, h, "cluster.jobs."+name, args, reply)
}

func (c *controller) beginJob(row job) (string, error) {
	if c.vipWriteAddress() == "" {
		return "", c.journal.save(row)
	}
	attempt := rand.Text()
	var result map[string]any
	err := c.clusterJournalRPC(context.Background(), "begin", map[string]any{
		"row": row, "attempt": attempt,
	}, &result)
	if err == nil {
		// The authoritative record already exists. The local copy is used for
		// read-only display if the authority later goes offline.
		_ = c.journal.save(row)
	}
	return attempt, err
}

func (c *controller) checkpointJob(row job, attempt string) error {
	if attempt == "" {
		return c.journal.save(row)
	}
	var result map[string]any
	if err := c.clusterJournalRPC(context.Background(), "save", map[string]any{
		"row": row, "attempt": attempt,
	}, &result); err != nil {
		return err
	}
	_ = c.journal.save(row)
	return nil
}

func (c *controller) rollbackJob(id string) (job, bool) {
	if c.vipWriteAddress() == "" {
		return c.journal.get(id)
	}
	var result struct {
		Row *job `json:"row"`
	}
	if err := c.clusterJournalRPC(context.Background(), "get", map[string]any{"id": id}, &result); err != nil || result.Row == nil {
		return job{}, false
	}
	return *result.Row, true
}

func (c *controller) visibleJobs(ctx context.Context) []jobView {
	local := c.journal.views()
	if c.vipWriteAddress() == "" {
		return local
	}
	var result struct {
		Jobs []jobView `json:"jobs"`
	}
	if err := c.clusterJournalRPC(ctx, "list", nil, &result); err != nil {
		for i := range local {
			local[i].Rollbackable = false
		}
		return local
	}
	merged := make(map[string]jobView, len(local)+len(result.Jobs))
	for _, v := range local {
		v.Rollbackable = false
		merged[v.ID] = v
	}
	for _, v := range result.Jobs {
		merged[v.ID] = v
	}
	out := make([]jobView, 0, len(merged))
	for _, v := range merged {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}
