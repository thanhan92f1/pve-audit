package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestBackupAge(t *testing.T) {
	cases := []struct {
		name string
		opts string
		want []want
	}{
		{"defaults", "", []want{
			{Critical, "qemu/102 (scratch)", "no backup found"},
			{Warning, "qemu/101 (db01)", "newest backup is 3d old (2026-01-12T12:00:00Z)"},
		}},
		{"only local storage", "storages: [local]", []want{
			{Critical, "qemu/100 (web01)", "no backup found"},
			{Critical, "qemu/101 (db01)", "newest backup is 10d old"},
			{Critical, "lxc/200 (dns01)", "no backup found"},
			{Critical, "qemu/102 (scratch)", "no backup found"},
		}},
		{"relaxed thresholds", "warn_after: 4d\ncritical_after: 2w\nmissing_severity: warning", []want{
			{Warning, "qemu/102 (scratch)", "no backup found"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newFixtureServer(t)
			runAndCompare(t, newTestEnv(t, srv), "backup-age", tc.opts, tc.want)
			if n := srv.Hits("/nodes/pve2/storage/pbs-main/content?content=backup"); n != 0 {
				t.Errorf("shared storage queried twice")
			}
		})
	}
}

func TestBackupAgeRejectsBadThresholds(t *testing.T) {
	def, _ := Lookup("backup-age")
	for _, opts := range []string{"warn_after: 7d\ncritical_after: 1d", "warn_after: soon", "warn_after: 0s", "unknown_key: 1"} {
		if _, _, err := def.configure(yamlNode(t, opts)); err == nil {
			t.Errorf("options %q accepted", opts)
		}
	}
}

func TestBackupAgeStorageError(t *testing.T) {
	srv := newFixtureServer(t)
	srv.HandleRaw("/nodes/pve1/storage/pbs-main/content?content=backup", http.StatusInternalServerError, `{"data":null}`)
	_, err := configureCheck(t, "backup-age", "")(context.Background(), newTestEnv(t, srv))
	if err == nil || !strings.Contains(err.Error(), "pve1/pbs-main") {
		t.Fatalf("want storage error, got %v", err)
	}
}

func TestBackupCoverage(t *testing.T) {
	srv := newFixtureServer(t)
	runAndCompare(t, newTestEnv(t, srv), "backup-coverage", "", []want{
		{Warning, "qemu/102 (scratch)", "not included in any backup job"},
	})
	runAndCompare(t, newTestEnv(t, srv), "backup-coverage", "severity: critical", []want{
		{Critical, "qemu/102 (scratch)", "not included"},
	})
}

func TestSnapshotAge(t *testing.T) {
	cases := []struct {
		name string
		opts string
		want []want
	}{
		{"defaults", "", []want{
			{Critical, "qemu/100 (web01)", `snapshot "pre-upgrade" is 40d old (2025-12-06T12:00:00Z)`},
			{Warning, "qemu/102 (scratch)", `snapshot "snapA" is 10d old`},
		}},
		{"tight thresholds", "warn_after: 2d\ncritical_after: 5d", []want{
			{Critical, "qemu/100 (web01)", `"pre-upgrade"`},
			{Critical, "qemu/102 (scratch)", `"snapA"`},
			{Warning, "qemu/102 (scratch)", `"snapB" is 3d old`},
		}},
		{"max count with ignored names", "max_count: 1\nignore_names: ['^autodaily']", []want{
			{Critical, "qemu/100 (web01)", `"pre-upgrade"`},
			{Warning, "qemu/102 (scratch)", "has 2 snapshots (limit 1)"},
			{Warning, "qemu/102 (scratch)", `"snapA"`},
		}},
		{"max count counts all", "max_count: 2", []want{
			{Critical, "qemu/100 (web01)", `"pre-upgrade"`},
			{Warning, "qemu/102 (scratch)", "has 3 snapshots (limit 2)"},
			{Warning, "qemu/102 (scratch)", `"snapA"`},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runAndCompare(t, newTestEnv(t, newFixtureServer(t)), "snapshot-age", tc.opts, tc.want)
		})
	}
}

func TestSnapshotAgeInvalidRegex(t *testing.T) {
	def, _ := Lookup("snapshot-age")
	if _, _, err := def.configure(yamlNode(t, "ignore_names: ['(']")); err == nil {
		t.Fatal("invalid regex accepted")
	}
}

func TestGuestAgent(t *testing.T) {
	srv := newFixtureServer(t)
	runAndCompare(t, newTestEnv(t, srv), "guest-agent", "", []want{
		{Warning, "qemu/101 (db01)", "agent: enabled=0,fstrim_cloned_disks=1"},
		{Warning, "qemu/102 (scratch)", "no agent option"},
	})
	runAndCompare(t, newTestEnv(t, srv), "guest-agent", "running_only: true\nseverity: info", []want{
		{Info, "qemu/101 (db01)", "not enabled"},
	})
}

func TestDiskOptions(t *testing.T) {
	cases := []struct {
		name string
		opts string
		want []want
	}{
		{"defaults", "", []want{
			{Warning, "qemu/101 (db01)", "sata0 on nfs-iso: missing discard=on"},
			{Warning, "qemu/101 (db01)", "scsi0 on local-lvm: missing discard=on, iothread=1 (needs scsihw virtio-scsi-single, current virtio-scsi-pci)"},
			{Warning, "qemu/101 (db01)", "virtio1 on local-lvm: missing iothread=1"},
		}},
		{"ssd storages only", "storages: [local-lvm]", []want{
			{Warning, "qemu/101 (db01)", "scsi0 on local-lvm"},
			{Warning, "qemu/101 (db01)", "virtio1 on local-lvm"},
		}},
		{"discard only", "require_iothread: false\nseverity: critical", []want{
			{Critical, "qemu/101 (db01)", "sata0 on nfs-iso: missing discard=on"},
			{Critical, "qemu/101 (db01)", "scsi0 on local-lvm: missing discard=on"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runAndCompare(t, newTestEnv(t, newFixtureServer(t)), "disk-options", tc.opts, tc.want)
			for _, f := range got {
				if strings.Contains(f.Message, "ide") || strings.Contains(f.Message, "unused") {
					t.Errorf("cdrom or unused disk reported: %s", f.Message)
				}
			}
		})
	}
	def, _ := Lookup("disk-options")
	if _, _, err := def.configure(yamlNode(t, "require_iothread: false\nrequire_discard: false")); err == nil {
		t.Fatal("disabling both requirements must be rejected")
	}
}

func TestHAProtection(t *testing.T) {
	cases := []struct {
		name string
		opts string
		want []want
	}{
		{"any", "", []want{
			{Info, "lxc/200 (dns01)", "neither HA-managed nor protected"},
			{Info, "qemu/102 (scratch)", "neither HA-managed nor protected"},
		}},
		{"only prod", "only_tags: [prod]\nseverity: warning", []want{
			{Warning, "lxc/200 (dns01)", "neither"},
		}},
		{"both", "require: both", []want{
			{Info, "qemu/100 (web01)", "protected but not HA-managed"},
			{Info, "qemu/101 (db01)", "HA-managed but protection is not enabled"},
			{Info, "lxc/200 (dns01)", "neither"},
			{Info, "qemu/102 (scratch)", "neither"},
		}},
		{"ha", "require: ha", []want{
			{Info, "qemu/100 (web01)", "not HA-managed"},
			{Info, "lxc/200 (dns01)", "not HA-managed"},
			{Info, "qemu/102 (scratch)", "not HA-managed"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runAndCompare(t, newTestEnv(t, newFixtureServer(t)), "ha-protection", tc.opts, tc.want)
		})
	}
	def, _ := Lookup("ha-protection")
	if _, _, err := def.configure(yamlNode(t, "require: sometimes")); err == nil {
		t.Fatal("invalid require accepted")
	}
}

func TestGuestConfigIsCached(t *testing.T) {
	srv := newFixtureServer(t)
	env := newTestEnv(t, srv)
	ctx := context.Background()
	for _, id := range []string{"guest-agent", "disk-options", "ha-protection"} {
		if _, err := configureCheck(t, id, "")(ctx, env); err != nil {
			t.Fatal(err)
		}
	}
	if n := srv.Hits("/nodes/pve1/qemu/101/config"); n != 1 {
		t.Fatalf("config fetched %d times, want 1", n)
	}
	if n := srv.Hits("/cluster/resources"); n != 1 {
		t.Fatalf("resources fetched %d times, want 1", n)
	}
}
