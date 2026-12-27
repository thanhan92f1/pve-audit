package checks

import (
	"context"
	"fmt"
	"sort"
)

type pendingUpdatesOptions struct {
	// WarnCount reports nodes with at least this many pending updates.
	WarnCount int `yaml:"warn_count"`
	// CriticalCount escalates to critical; 0 disables.
	CriticalCount int `yaml:"critical_count"`
	// CriticalPackages lists regular expressions of package names whose
	// pending update is always critical, e.g. '^openssl$'.
	CriticalPackages []string `yaml:"critical_packages"`
}

func (o pendingUpdatesOptions) Validate() error {
	if o.WarnCount < 1 {
		return fmt.Errorf("warn_count must be at least 1")
	}
	if o.CriticalCount != 0 && o.CriticalCount < o.WarnCount {
		return fmt.Errorf("critical_count must be 0 (disabled) or not lower than warn_count")
	}
	_, err := compileAll("critical_packages", o.CriticalPackages)
	return err
}

func init() {
	Register(Define("pending-updates",
		"Nodes with pending package updates (as of the node's last apt update)",
		true,
		func() pendingUpdatesOptions { return pendingUpdatesOptions{WarnCount: 1} },
		runPendingUpdates))
}

func runPendingUpdates(ctx context.Context, env *Env, o pendingUpdatesOptions) ([]Finding, error) {
	critical, err := compileAll("critical_packages", o.CriticalPackages)
	if err != nil {
		return nil, err
	}
	nodes, err := env.OnlineNodes(ctx)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, n := range nodes {
		pkgs, err := env.PVE.AptUpdates(ctx, n.Node)
		if err != nil {
			return nil, fmt.Errorf("node %s: %w", n.Node, err)
		}
		if len(pkgs) < o.WarnCount {
			continue
		}
		names := make([]string, 0, len(pkgs))
		var hot []string
		for _, p := range pkgs {
			names = append(names, p.Package)
			if matchAny(critical, p.Package) {
				hot = append(hot, fmt.Sprintf("%s %s -> %s", p.Package, p.OldVersion, p.Version))
			}
		}
		sort.Strings(names)
		sort.Strings(hot)
		sev := Warning
		if len(hot) > 0 || (o.CriticalCount > 0 && len(pkgs) >= o.CriticalCount) {
			sev = Critical
		}
		msg := fmt.Sprintf("%d package updates pending: %s", len(pkgs), joinComma(truncateList(names, 8)))
		if len(hot) > 0 {
			msg += "; critical: " + joinComma(hot)
		}
		out = append(out, newFinding(sev, n.Node, n.Label(), "%s", msg))
	}
	return out, nil
}

// truncateList keeps the first limit items and notes how many were dropped.
func truncateList(items []string, limit int) []string {
	if len(items) <= limit {
		return items
	}
	out := append([]string{}, items[:limit]...)
	return append(out, fmt.Sprintf("and %d more", len(items)-limit))
}
