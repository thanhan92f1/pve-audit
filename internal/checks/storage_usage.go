package checks

import (
	"context"
	"fmt"
)

type storageUsageOptions struct {
	WarnPercent         float64  `yaml:"warn_percent"`
	CriticalPercent     float64  `yaml:"critical_percent"`
	Ignore              []string `yaml:"ignore"`
	UnavailableSeverity Severity `yaml:"unavailable_severity"`
}

func (o storageUsageOptions) Validate() error {
	if o.WarnPercent <= 0 || o.WarnPercent > 100 || o.CriticalPercent <= 0 || o.CriticalPercent > 100 {
		return fmt.Errorf("warn_percent and critical_percent must be between 0 and 100")
	}
	if o.CriticalPercent < o.WarnPercent {
		return fmt.Errorf("critical_percent must not be lower than warn_percent")
	}
	return nil
}

func init() {
	Register(Define("storage-usage",
		"Storages that are nearly full or not available",
		true,
		func() storageUsageOptions {
			return storageUsageOptions{WarnPercent: 80, CriticalPercent: 90, UnavailableSeverity: Warning}
		},
		runStorageUsage))
}

func runStorageUsage(ctx context.Context, env *Env, o storageUsageOptions) ([]Finding, error) {
	storages, err := env.Storages(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := env.OnlineNodes(ctx)
	if err != nil {
		return nil, err
	}
	online := map[string]bool{}
	for _, n := range nodes {
		online[n.Node] = true
	}
	ignore := stringSet(o.Ignore)
	sharedDone := map[string]bool{}
	var out []Finding
	for _, s := range storages {
		if ignore[s.Storage] || !online[s.Node] {
			continue
		}
		if s.Status != "available" {
			out = append(out, newFinding(o.UnavailableSeverity, s.Node, s.Label(),
				"storage is not available on this node (status: %s)", s.Status))
			continue
		}
		if s.MaxDisk <= 0 {
			continue
		}
		node := s.Node
		if s.Shared != 0 {
			if sharedDone[s.Storage] {
				continue
			}
			sharedDone[s.Storage] = true
			node = ""
		}
		pct := float64(s.Disk) / float64(s.MaxDisk) * 100
		sev := Severity(0)
		switch {
		case pct >= o.CriticalPercent:
			sev = Critical
		case pct >= o.WarnPercent:
			sev = Warning
		}
		if sev != 0 {
			out = append(out, newFinding(sev, node, s.Label(), "%.1f%% used (%s of %s)",
				pct, humanBytes(int64(s.Disk)), humanBytes(int64(s.MaxDisk))))
		}
	}
	return out, nil
}

// humanBytes formats n with binary units, as the Proxmox UI does.
func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 5; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
