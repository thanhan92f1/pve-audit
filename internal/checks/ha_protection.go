package checks

import (
	"context"
	"fmt"

	"github.com/thanhan92f1/pve-audit/internal/pve"
)

type haProtectionOptions struct {
	// Require is "any" (HA or protection), "ha", "protection" or "both".
	Require string `yaml:"require"`
	// OnlyTags limits the check to guests with at least one of these tags,
	// for example "prod".
	OnlyTags []string `yaml:"only_tags"`
	Severity Severity `yaml:"severity"`
}

func (o haProtectionOptions) Validate() error {
	switch o.Require {
	case "any", "ha", "protection", "both":
		return nil
	}
	return fmt.Errorf("require must be any, ha, protection or both (got %q)", o.Require)
}

func init() {
	Register(Define("ha-protection",
		"Guests that are neither HA-managed nor protected against accidental removal",
		true,
		func() haProtectionOptions { return haProtectionOptions{Require: "any", Severity: Info} },
		runHAProtection))
}

func runHAProtection(ctx context.Context, env *Env, o haProtectionOptions) ([]Finding, error) {
	guests, err := env.Guests(ctx)
	if err != nil || len(guests) == 0 {
		return nil, err
	}
	haList, err := env.PVE.HAResources(ctx)
	if err != nil {
		return nil, err
	}
	managed := map[int64]bool{}
	for _, h := range haList {
		if id, ok := h.VMID(); ok && h.State != "ignored" {
			managed[id] = true
		}
	}
	var out []Finding
	for _, g := range guests {
		if len(o.OnlyTags) > 0 && !hasAnyTag(g, o.OnlyTags) {
			continue
		}
		cfg, err := env.GuestConfig(ctx, g)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", g.Label(), err)
		}
		ha := managed[int64(g.VMID)]
		prot, _ := pve.ParseBool(cfg["protection"])
		var msg string
		switch o.Require {
		case "any":
			if !ha && !prot {
				msg = "neither HA-managed nor protected"
			}
		case "ha":
			if !ha {
				msg = "not HA-managed"
			}
		case "protection":
			if !prot {
				msg = "protection is not enabled"
			}
		case "both":
			switch {
			case !ha && !prot:
				msg = "neither HA-managed nor protected"
			case !ha:
				msg = "protected but not HA-managed"
			case !prot:
				msg = "HA-managed but protection is not enabled"
			}
		}
		if msg != "" {
			out = append(out, guestFinding(g, o.Severity, "%s", msg))
		}
	}
	return out, nil
}
