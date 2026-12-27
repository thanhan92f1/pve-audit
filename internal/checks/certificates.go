package checks

import (
	"context"
	"fmt"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/config"
)

type certificatesOptions struct {
	WarnBefore     config.Duration `yaml:"warn_before"`
	CriticalBefore config.Duration `yaml:"critical_before"`
	IgnoreFiles    []string        `yaml:"ignore_files"`
}

func (o certificatesOptions) Validate() error {
	if o.WarnBefore <= 0 || o.CriticalBefore <= 0 {
		return fmt.Errorf("warn_before and critical_before must be positive")
	}
	if o.CriticalBefore > o.WarnBefore {
		return fmt.Errorf("critical_before must not be longer than warn_before")
	}
	return nil
}

func init() {
	Register(Define("certificates",
		"Node TLS certificates that are expired or expire soon",
		true,
		func() certificatesOptions {
			return certificatesOptions{
				WarnBefore:     config.Duration(30 * 24 * time.Hour),
				CriticalBefore: config.Duration(7 * 24 * time.Hour),
			}
		},
		runCertificates))
}

func runCertificates(ctx context.Context, env *Env, o certificatesOptions) ([]Finding, error) {
	nodes, err := env.OnlineNodes(ctx)
	if err != nil {
		return nil, err
	}
	ignore := stringSet(o.IgnoreFiles)
	now := env.now()
	var out []Finding
	for _, n := range nodes {
		certs, err := env.PVE.Certificates(ctx, n.Node)
		if err != nil {
			return nil, fmt.Errorf("node %s: %w", n.Node, err)
		}
		for _, c := range certs {
			if c.NotAfter == 0 || ignore[c.Filename] {
				continue
			}
			expiry := time.Unix(int64(c.NotAfter), 0)
			left := expiry.Sub(now)
			switch {
			case left <= 0:
				out = append(out, newFinding(Critical, n.Node, n.Label(), "certificate %s expired %s ago (%s)",
					c.Filename, humanDuration(-left), unixTime(int64(c.NotAfter))))
			case left <= o.CriticalBefore.D():
				out = append(out, newFinding(Critical, n.Node, n.Label(), "certificate %s expires in %s (%s)",
					c.Filename, humanDuration(left), unixTime(int64(c.NotAfter))))
			case left <= o.WarnBefore.D():
				out = append(out, newFinding(Warning, n.Node, n.Label(), "certificate %s expires in %s (%s)",
					c.Filename, humanDuration(left), unixTime(int64(c.NotAfter))))
			}
		}
	}
	return out, nil
}
