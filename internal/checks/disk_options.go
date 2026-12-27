package checks

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/thanhan92f1/pve-audit/internal/pve"
)

type diskOptionsOptions struct {
	// Storages limits the check to disks on these storages (for example the
	// SSD/NVMe backed ones). Empty means every storage.
	Storages        []string `yaml:"storages"`
	RequireDiscard  bool     `yaml:"require_discard"`
	RequireIOThread bool     `yaml:"require_iothread"`
	Severity        Severity `yaml:"severity"`
}

func (o diskOptionsOptions) Validate() error {
	if !o.RequireDiscard && !o.RequireIOThread {
		return fmt.Errorf("at least one of require_discard and require_iothread must be true")
	}
	return nil
}

var diskKeyRe = regexp.MustCompile(`^(scsi|virtio|sata|ide)[0-9]+$`)

func init() {
	Register(Define("disk-options",
		"VM disks without discard=on or iothread=1 (on the configured storages)",
		true,
		func() diskOptionsOptions {
			return diskOptionsOptions{RequireDiscard: true, RequireIOThread: true, Severity: Warning}
		},
		runDiskOptions))
}

func runDiskOptions(ctx context.Context, env *Env, o diskOptionsOptions) ([]Finding, error) {
	guests, err := env.Guests(ctx)
	if err != nil {
		return nil, err
	}
	only := stringSet(o.Storages)
	var out []Finding
	for _, g := range guests {
		if g.Type != "qemu" {
			continue
		}
		cfg, err := env.GuestConfig(ctx, g)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", g.Label(), err)
		}
		scsihw := cfg["scsihw"]
		if scsihw == "" {
			scsihw = "lsi"
		}
		keys := make([]string, 0, len(cfg))
		for k := range cfg {
			if diskKeyRe.MatchString(k) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			props := pve.ParsePropertyString(cfg[key], "file")
			file := props["file"]
			if props["media"] == "cdrom" || file == "" || file == "none" {
				continue
			}
			storage := pve.VolumeStorage(file)
			if len(only) > 0 && !only[storage] {
				continue
			}
			var missing []string
			if o.RequireDiscard && props["discard"] != "on" {
				missing = append(missing, "discard=on")
			}
			if o.RequireIOThread {
				missing = append(missing, iothreadProblem(key, scsihw, props["iothread"])...)
			}
			if len(missing) == 0 {
				continue
			}
			where := storage
			if where == "" {
				where = file
			}
			out = append(out, guestFinding(g, o.Severity, "%s on %s: missing %s", key, where, joinComma(missing)))
		}
	}
	return out, nil
}

// iothreadProblem returns what is missing for an IO thread on disk key.
// Only virtio-blk disks and SCSI disks on a virtio-scsi-single controller
// can use a dedicated IO thread; SATA and IDE cannot.
func iothreadProblem(key, scsihw, value string) []string {
	on, _ := pve.ParseBool(value)
	switch {
	case strings.HasPrefix(key, "virtio"):
		if !on {
			return []string{"iothread=1"}
		}
	case strings.HasPrefix(key, "scsi"):
		if scsihw != "virtio-scsi-single" {
			return []string{"iothread=1 (needs scsihw virtio-scsi-single, current " + scsihw + ")"}
		}
		if !on {
			return []string{"iothread=1"}
		}
	}
	return nil
}
