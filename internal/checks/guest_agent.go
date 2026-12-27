package checks

import (
	"context"
	"fmt"

	"github.com/thanhan92f1/pve-audit/internal/pve"
)

type guestAgentOptions struct {
	Severity Severity `yaml:"severity"`
	// RunningOnly limits the check to running VMs.
	RunningOnly bool `yaml:"running_only"`
}

func init() {
	Register(Define("guest-agent",
		"VMs without the QEMU guest agent enabled (needed for clean shutdown, fs-freeze during backup and IP reporting)",
		true,
		func() guestAgentOptions { return guestAgentOptions{Severity: Warning} },
		runGuestAgent))
}

func runGuestAgent(ctx context.Context, env *Env, o guestAgentOptions) ([]Finding, error) {
	guests, err := env.Guests(ctx)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, g := range guests {
		if g.Type != "qemu" || (o.RunningOnly && g.Status != "running") {
			continue
		}
		cfg, err := env.GuestConfig(ctx, g)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", g.Label(), err)
		}
		raw, present := cfg["agent"]
		if !present {
			out = append(out, guestFinding(g, o.Severity, "QEMU guest agent is not enabled (no agent option)"))
			continue
		}
		on, ok := pve.ParseBool(pve.ParsePropertyString(raw, "enabled")["enabled"])
		if !ok || !on {
			out = append(out, guestFinding(g, o.Severity, "QEMU guest agent is not enabled (agent: %s)", raw))
		}
	}
	return out, nil
}
