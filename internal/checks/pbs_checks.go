package checks

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/config"
	"github.com/thanhan92f1/pve-audit/internal/pbs"
	"github.com/thanhan92f1/pve-audit/internal/pve"
)

// pbsType maps a Proxmox VE guest type to the PBS backup type.
func pbsType(guestType string) string {
	if guestType == "lxc" {
		return "ct"
	}
	return "vm"
}

func pbsKey(typ, id string) string { return typ + "/" + id }

func guestPBSKey(g pve.Resource) string {
	return pbsKey(pbsType(g.Type), strconv.FormatInt(int64(g.VMID), 10))
}

func requirePBS(d Definition) Definition {
	d.RequiresPBS = true
	return d
}

func pbsTarget(env *Env) (*PBSTarget, error) {
	if env.PBS == nil || env.PBS.Client == nil {
		return nil, fmt.Errorf("no pbs section configured")
	}
	return env.PBS, nil
}

// --- pbs-backup-age ---

type pbsBackupAgeOptions struct {
	WarnAfter       config.Duration `yaml:"warn_after"`
	CriticalAfter   config.Duration `yaml:"critical_after"`
	MissingSeverity Severity        `yaml:"missing_severity"`
}

func (o pbsBackupAgeOptions) Validate() error { return validateAges(o.WarnAfter, o.CriticalAfter) }

func init() {
	Register(requirePBS(Define("pbs-backup-age",
		"Guests whose newest backup group snapshot on the Proxmox Backup Server is too old or missing",
		true,
		func() pbsBackupAgeOptions {
			return pbsBackupAgeOptions{
				WarnAfter:       config.Duration(36 * time.Hour),
				CriticalAfter:   config.Duration(7 * 24 * time.Hour),
				MissingSeverity: Critical,
			}
		},
		runPBSBackupAge)))
}

func runPBSBackupAge(ctx context.Context, env *Env, o pbsBackupAgeOptions) ([]Finding, error) {
	target, err := pbsTarget(env)
	if err != nil {
		return nil, err
	}
	guests, err := env.Guests(ctx)
	if err != nil || len(guests) == 0 {
		return nil, err
	}
	type newestBackup struct {
		ts    int64
		store string
	}
	newest := map[string]newestBackup{}
	for _, store := range target.Datastores {
		groups, err := target.Client.Groups(ctx, store, target.Namespace)
		if err != nil {
			return nil, fmt.Errorf("datastore %s: %w", store, err)
		}
		for _, g := range groups {
			k := pbsKey(g.Type, g.ID)
			if ts := int64(g.LastBackup); ts > newest[k].ts {
				newest[k] = newestBackup{ts: ts, store: store}
			}
		}
	}
	now := env.now()
	var out []Finding
	for _, g := range guests {
		nb, ok := newest[guestPBSKey(g)]
		if !ok {
			out = append(out, guestFinding(g, o.MissingSeverity, "no backup group in PBS datastores %s", joinComma(target.Datastores)))
			continue
		}
		age := now.Sub(time.Unix(nb.ts, 0))
		if sev, bad := ageSeverity(age, o.WarnAfter, o.CriticalAfter); bad {
			out = append(out, guestFinding(g, sev, "newest PBS backup is %s old (datastore %s, %s)",
				humanDuration(age), nb.store, unixTime(nb.ts)))
		}
	}
	return out, nil
}

// --- pbs-verify ---

type pbsVerifyOptions struct {
	// MaxAge reports snapshots whose last verification is older than this.
	MaxAge config.Duration `yaml:"max_age"`
	// Grace skips unverified snapshots younger than this, so that a
	// nightly verify job has time to run.
	Grace              config.Duration `yaml:"grace"`
	UnverifiedSeverity Severity        `yaml:"unverified_severity"`
	FailedSeverity     Severity        `yaml:"failed_severity"`
}

func (o pbsVerifyOptions) Validate() error {
	if o.MaxAge <= 0 || o.Grace < 0 {
		return fmt.Errorf("max_age must be positive and grace must not be negative")
	}
	return nil
}

func init() {
	Register(requirePBS(Define("pbs-verify",
		"Latest PBS snapshot per guest that failed verification, was never verified, or was verified too long ago",
		true,
		func() pbsVerifyOptions {
			return pbsVerifyOptions{
				MaxAge:             config.Duration(30 * 24 * time.Hour),
				Grace:              config.Duration(36 * time.Hour),
				UnverifiedSeverity: Warning,
				FailedSeverity:     Critical,
			}
		},
		runPBSVerify)))
}

func runPBSVerify(ctx context.Context, env *Env, o pbsVerifyOptions) ([]Finding, error) {
	target, err := pbsTarget(env)
	if err != nil {
		return nil, err
	}
	guests, err := env.Guests(ctx)
	if err != nil || len(guests) == 0 {
		return nil, err
	}
	byKey := map[string]pve.Resource{}
	for _, g := range guests {
		byKey[guestPBSKey(g)] = g
	}
	now := env.now()
	var out []Finding
	for _, store := range target.Datastores {
		snaps, err := target.Client.Snapshots(ctx, store, target.Namespace)
		if err != nil {
			return nil, fmt.Errorf("datastore %s: %w", store, err)
		}
		latest := map[string]pbs.Snapshot{}
		for _, s := range snaps {
			k := pbsKey(s.Type, s.ID)
			if cur, ok := latest[k]; !ok || s.Time > cur.Time {
				latest[k] = s
			}
		}
		for k, s := range latest {
			g, ok := byKey[k]
			if !ok {
				continue
			}
			snapTime := unixTime(int64(s.Time))
			v := s.Verification
			switch {
			case v == nil || v.State == "":
				if now.Sub(time.Unix(int64(s.Time), 0)) >= o.Grace.D() {
					out = append(out, guestFinding(g, o.UnverifiedSeverity,
						"latest snapshot %s in datastore %s was never verified", snapTime, store))
				}
			case v.State != "ok":
				out = append(out, guestFinding(g, o.FailedSeverity,
					"latest snapshot %s in datastore %s failed verification (state: %s)", snapTime, store, v.State))
			default:
				if at, ok := v.StartTime(); ok && now.Sub(at) >= o.MaxAge.D() {
					out = append(out, guestFinding(g, o.UnverifiedSeverity,
						"latest snapshot %s in datastore %s was last verified %s ago", snapTime, store, humanDuration(now.Sub(at))))
				}
			}
		}
	}
	return out, nil
}
