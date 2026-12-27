package checks

import (
	"context"
	"fmt"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/config"
)

type snapshotAgeOptions struct {
	WarnAfter     config.Duration `yaml:"warn_after"`
	CriticalAfter config.Duration `yaml:"critical_after"`
	// MaxCount reports guests with more snapshots than this; 0 disables.
	MaxCount int `yaml:"max_count"`
	// IgnoreNames lists regular expressions of snapshot names to skip,
	// for example those managed by an automatic snapshot tool.
	IgnoreNames []string `yaml:"ignore_names"`
}

func (o snapshotAgeOptions) Validate() error {
	if err := validateAges(o.WarnAfter, o.CriticalAfter); err != nil {
		return err
	}
	if o.MaxCount < 0 {
		return fmt.Errorf("max_count must not be negative")
	}
	_, err := compileAll("ignore_names", o.IgnoreNames)
	return err
}

func init() {
	Register(Define("snapshot-age",
		"Forgotten snapshots: snapshots older than a threshold, or too many per guest",
		true,
		func() snapshotAgeOptions {
			return snapshotAgeOptions{
				WarnAfter:     config.Duration(7 * 24 * time.Hour),
				CriticalAfter: config.Duration(30 * 24 * time.Hour),
			}
		},
		runSnapshotAge))
}

func runSnapshotAge(ctx context.Context, env *Env, o snapshotAgeOptions) ([]Finding, error) {
	ignore, err := compileAll("ignore_names", o.IgnoreNames)
	if err != nil {
		return nil, err
	}
	guests, err := env.Guests(ctx)
	if err != nil {
		return nil, err
	}
	now := env.now()
	var out []Finding
	for _, g := range guests {
		snaps, err := env.PVE.Snapshots(ctx, g.Node, g.Type, int64(g.VMID))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", g.Label(), err)
		}
		count := 0
		for _, s := range snaps {
			if s.Name == "current" || matchAny(ignore, s.Name) {
				continue
			}
			count++
			if s.SnapTime == 0 {
				continue
			}
			age := now.Sub(time.Unix(int64(s.SnapTime), 0))
			if sev, bad := ageSeverity(age, o.WarnAfter, o.CriticalAfter); bad {
				out = append(out, guestFinding(g, sev, "snapshot %q is %s old (%s)",
					s.Name, humanDuration(age), unixTime(int64(s.SnapTime))))
			}
		}
		if o.MaxCount > 0 && count > o.MaxCount {
			out = append(out, guestFinding(g, Warning, "has %d snapshots (limit %d)", count, o.MaxCount))
		}
	}
	return out, nil
}
