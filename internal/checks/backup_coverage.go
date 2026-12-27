package checks

import "context"

type backupCoverageOptions struct {
	Severity Severity `yaml:"severity"`
}

func init() {
	Register(Define("backup-coverage",
		"Guests that are not included in any scheduled backup job",
		true,
		func() backupCoverageOptions { return backupCoverageOptions{Severity: Warning} },
		runBackupCoverage))
}

func runBackupCoverage(ctx context.Context, env *Env, o backupCoverageOptions) ([]Finding, error) {
	guests, err := env.Guests(ctx)
	if err != nil || len(guests) == 0 {
		return nil, err
	}
	list, err := env.PVE.NotBackedUp(ctx)
	if err != nil {
		return nil, err
	}
	uncovered := map[int64]bool{}
	for _, n := range list {
		uncovered[int64(n.VMID)] = true
	}
	var out []Finding
	for _, g := range guests {
		if uncovered[int64(g.VMID)] {
			out = append(out, guestFinding(g, o.Severity, "not included in any backup job"))
		}
	}
	return out, nil
}
