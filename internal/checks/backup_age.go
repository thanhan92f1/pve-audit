package checks

import (
	"context"
	"fmt"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/config"
)

type backupAgeOptions struct {
	WarnAfter       config.Duration `yaml:"warn_after"`
	CriticalAfter   config.Duration `yaml:"critical_after"`
	Storages        []string        `yaml:"storages"`
	MissingSeverity Severity        `yaml:"missing_severity"`
}

func (o backupAgeOptions) Validate() error { return validateAges(o.WarnAfter, o.CriticalAfter) }

func init() {
	Register(Define("backup-age",
		"Guests whose newest backup on a Proxmox VE backup storage (vzdump or PBS) is too old or missing",
		true,
		func() backupAgeOptions {
			return backupAgeOptions{
				WarnAfter:       config.Duration(36 * time.Hour),
				CriticalAfter:   config.Duration(7 * 24 * time.Hour),
				MissingSeverity: Critical,
			}
		},
		runBackupAge))
}

func runBackupAge(ctx context.Context, env *Env, o backupAgeOptions) ([]Finding, error) {
	guests, err := env.Guests(ctx)
	if err != nil || len(guests) == 0 {
		return nil, err
	}
	storages, err := env.Storages(ctx)
	if err != nil {
		return nil, err
	}
	only := stringSet(o.Storages)
	newest := map[int64]int64{}
	sharedSeen := map[string]bool{}
	for _, s := range storages {
		if !s.HasContent("backup") || s.Status != "available" {
			continue
		}
		if len(only) > 0 && !only[s.Storage] {
			continue
		}
		if s.Shared != 0 {
			if sharedSeen[s.Storage] {
				continue
			}
			sharedSeen[s.Storage] = true
		}
		vols, err := env.PVE.StorageContent(ctx, s.Node, s.Storage, "backup")
		if err != nil {
			return nil, fmt.Errorf("listing backups on %s/%s: %w", s.Node, s.Storage, err)
		}
		for _, v := range vols {
			id, ts := int64(v.VMID), int64(v.CTime)
			if id == 0 || ts == 0 {
				continue
			}
			if ts > newest[id] {
				newest[id] = ts
			}
		}
	}

	now := env.now()
	var out []Finding
	for _, g := range guests {
		ts, ok := newest[int64(g.VMID)]
		if !ok {
			out = append(out, guestFinding(g, o.MissingSeverity, "no backup found on any backup storage"))
			continue
		}
		age := now.Sub(time.Unix(ts, 0))
		if sev, bad := ageSeverity(age, o.WarnAfter, o.CriticalAfter); bad {
			out = append(out, guestFinding(g, sev, "newest backup is %s old (%s)", humanDuration(age), unixTime(ts)))
		}
	}
	return out, nil
}
