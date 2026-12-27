package checks

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/thanhan92f1/pve-audit/internal/pvetest"
)

func TestNodeStatus(t *testing.T) {
	runAndCompare(t, newTestEnv(t, newFixtureServer(t)), "node-status", "", []want{
		{Critical, "node/pve3", "node is not online (status: offline)"},
	})
	env := newTestEnv(t, newFixtureServer(t))
	env.Exclude.Nodes = map[string]bool{"pve3": true}
	runAndCompare(t, env, "node-status", "", nil)
}

func TestStorageUsage(t *testing.T) {
	cases := []struct {
		name string
		opts string
		want []want
	}{
		{"defaults", "", []want{
			{Critical, "storage/local-lvm", "95.0% used (88.5 GiB of 93.1 GiB)"},
			{Warning, "storage/local-lvm", "85.0% used"},
			{Warning, "storage/nfs-iso", "not available on this node (status: unknown)"},
			{Warning, "storage/nfs-iso", "not available"},
		}},
		{"ignore and raise", "ignore: [nfs-iso]\nwarn_percent: 90\ncritical_percent: 99", []want{
			{Warning, "storage/local-lvm", "95.0% used"},
		}},
		{"shared storage reported once", "warn_percent: 20\ncritical_percent: 99\nignore: [nfs-iso, local-lvm]", []want{
			{Warning, "storage/pbs-main", "30.0% used"},
			{Warning, "storage/local", "50.0% used"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runAndCompare(t, newTestEnv(t, newFixtureServer(t)), "storage-usage", tc.opts, tc.want)
			for _, f := range got {
				if f.Target == "storage/pbs-main" && f.Node != "" {
					t.Errorf("shared storage finding should not name a node: %+v", f)
				}
			}
		})
	}
	def, _ := Lookup("storage-usage")
	for _, opts := range []string{"warn_percent: 95\ncritical_percent: 90", "warn_percent: 0", "critical_percent: 150"} {
		if _, _, err := def.configure(yamlNode(t, opts)); err == nil {
			t.Errorf("options %q accepted", opts)
		}
	}
}

func TestHumanBytes(t *testing.T) {
	cases := map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1.0 KiB", 1536: "1.5 KiB", 1 << 30: "1.0 GiB", 5 << 40: "5.0 TiB"}
	for in, want := range cases {
		if got := humanBytes(in); got != want {
			t.Errorf("humanBytes(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestPendingUpdates(t *testing.T) {
	cases := []struct {
		name string
		opts string
		want []want
	}{
		{"defaults", "", []want{
			{Warning, "node/pve1", "3 package updates pending: libssl3, openssh-server, pve-manager"},
		}},
		{"critical package", "critical_packages: ['^libssl']", []want{
			{Critical, "node/pve1", "critical: libssl3 3.0.14-1~deb12u2 -> 3.0.15-1~deb12u1"},
		}},
		{"critical count", "critical_count: 3", []want{
			{Critical, "node/pve1", "3 package updates pending"},
		}},
		{"high warn count", "warn_count: 5", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runAndCompare(t, newTestEnv(t, newFixtureServer(t)), "pending-updates", tc.opts, tc.want)
		})
	}
	if got := truncateList([]string{"a", "b", "c"}, 2); strings.Join(got, ",") != "a,b,and 1 more" {
		t.Errorf("truncateList = %v", got)
	}
	def, _ := Lookup("pending-updates")
	for _, opts := range []string{"warn_count: 0", "warn_count: 5\ncritical_count: 2", "critical_packages: ['[']"} {
		if _, _, err := def.configure(yamlNode(t, opts)); err == nil {
			t.Errorf("options %q accepted", opts)
		}
	}
}

func TestRepositories(t *testing.T) {
	srv := newFixtureServer(t)
	runAndCompare(t, newTestEnv(t, srv), "repositories", "", []want{
		{Warning, "node/pve1", "cannot parse /etc/apt/sources.list.d/broken.list: malformed entry on line 1"},
		{Warning, "node/pve1", "enterprise repository is enabled but the node has no active subscription (status: notfound)"},
		{Warning, "node/pve2", "The no-subscription repository is not recommended for production use! (/etc/apt/sources.list.d/pve-no-subscription.list)"},
	})
	runAndCompare(t, newTestEnv(t, srv), "repositories", "ignore_messages: ['no-subscription repository']\nseverity: info", []want{
		{Info, "node/pve1", "cannot parse"},
		{Info, "node/pve1", "enterprise repository"},
	})
	if srv.Hits("/nodes/pve2/subscription") != 0 {
		t.Error("subscription must only be queried when the enterprise repository is enabled")
	}
}

func TestRepositoriesActiveSubscription(t *testing.T) {
	srv := newFixtureServer(t)
	srv.Handle("/nodes/pve1/subscription", `{"status":"Active","level":"c","productname":"Proxmox VE Community Subscription 1 CPU/year"}`)
	runAndCompare(t, newTestEnv(t, srv), "repositories", "", []want{
		{Warning, "node/pve1", "cannot parse"},
		{Warning, "node/pve2", "no-subscription"},
	})
}

func TestCertificates(t *testing.T) {
	runAndCompare(t, newTestEnv(t, newFixtureServer(t)), "certificates", "", []want{
		{Critical, "node/pve1", "certificate pveproxy-ssl.pem expires in 5d (2026-01-20T12:00:00Z)"},
		{Critical, "node/pve2", "certificate pve-ssl.pem expired 3d ago (2026-01-12T12:00:00Z)"},
		{Warning, "node/pve1", "certificate pve-ssl.pem expires in 20d"},
	})
	runAndCompare(t, newTestEnv(t, newFixtureServer(t)), "certificates", "warn_before: 10d\ncritical_before: 1d\nignore_files: [pve-ssl.pem]", []want{
		{Warning, "node/pve1", "pveproxy-ssl.pem expires in 5d"},
	})
	def, _ := Lookup("certificates")
	if _, _, err := def.configure(yamlNode(t, "warn_before: 1d\ncritical_before: 7d")); err == nil {
		t.Error("critical_before > warn_before accepted")
	}
}

func TestNodeChecksSkipOfflineNodes(t *testing.T) {
	srv := newFixtureServer(t)
	env := newTestEnv(t, srv)
	for _, id := range []string{"pending-updates", "repositories", "certificates", "storage-usage"} {
		if _, err := configureCheck(t, id, "")(context.Background(), env); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	for _, p := range []string{"/nodes/pve3/apt/update", "/nodes/pve3/apt/repositories", "/nodes/pve3/certificates/info"} {
		if srv.Hits(p) != 0 {
			t.Errorf("offline node queried: %s", p)
		}
	}
}

func TestNodeCheckReportsAPIError(t *testing.T) {
	srv := newFixtureServer(t)
	srv.HandleRaw("/nodes/pve2/apt/update", http.StatusForbidden, `{"data":null}`)
	_, err := configureCheck(t, "pending-updates", "")(context.Background(), newTestEnv(t, srv))
	if err == nil || !strings.Contains(err.Error(), "node pve2") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("got %v", err)
	}
}

func TestPBSBackupAge(t *testing.T) {
	env := withPBS(t, newTestEnv(t, newFixtureServer(t)), newPBSFixtureServer(t), "main", "offsite")
	runAndCompare(t, env, "pbs-backup-age", "", []want{
		{Critical, "qemu/102 (scratch)", "no backup group in PBS datastores main, offsite"},
		{Warning, "qemu/101 (db01)", "newest PBS backup is 3d old (datastore main, 2026-01-12T12:00:00Z)"},
	})
	offsite := withPBS(t, newTestEnv(t, newFixtureServer(t)), newPBSFixtureServer(t), "offsite")
	runAndCompare(t, offsite, "pbs-backup-age", "missing_severity: warning", []want{
		{Critical, "qemu/100 (web01)", "40d old (datastore offsite"},
		{Critical, "qemu/101 (db01)", "10d old"},
		{Warning, "lxc/200 (dns01)", "no backup group"},
		{Warning, "qemu/102 (scratch)", "no backup group"},
	})
}

func TestPBSVerify(t *testing.T) {
	env := withPBS(t, newTestEnv(t, newFixtureServer(t)), newPBSFixtureServer(t), "main", "offsite")
	runAndCompare(t, env, "pbs-verify", "", []want{
		{Critical, "lxc/200 (dns01)", "latest snapshot 2026-01-14T12:00:00Z in datastore main failed verification (state: failed)"},
		{Warning, "qemu/100 (web01)", "in datastore offsite was last verified 40d ago"},
		{Warning, "qemu/101 (db01)", "latest snapshot 2026-01-12T12:00:00Z in datastore main was never verified"},
	})
	strict := withPBS(t, newTestEnv(t, newFixtureServer(t)), newPBSFixtureServer(t), "main")
	runAndCompare(t, strict, "pbs-verify", "grace: 0s\nunverified_severity: critical", []want{
		{Critical, "qemu/100 (web01)", "latest snapshot 2026-01-15T00:00:00Z in datastore main was never verified"},
		{Critical, "qemu/101 (db01)", "never verified"},
		{Critical, "lxc/200 (dns01)", "failed verification"},
	})
}

func TestPBSChecksNeedPBS(t *testing.T) {
	_, err := configureCheck(t, "pbs-verify", "")(context.Background(), newTestEnv(t, newFixtureServer(t)))
	if err == nil {
		t.Fatal("pbs check without PBS must fail")
	}
	active, err := Configure(Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ids(active), "pbs-") {
		t.Fatalf("PBS checks must be skipped without a pbs section: %s", ids(active))
	}
	if _, err := Configure(Settings{Only: []string{"pbs-verify"}}); err == nil {
		t.Fatal("explicitly selected PBS check without pbs section must be an error")
	}
	withPBSConfigured, err := Configure(Settings{PBSConfigured: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ids(withPBSConfigured), "pbs-backup-age") || !strings.Contains(ids(withPBSConfigured), "pbs-verify") {
		t.Fatalf("PBS checks missing: %s", ids(withPBSConfigured))
	}
}

func TestPBSNamespaceQuery(t *testing.T) {
	pbsSrv := pvetest.New(t, testPBSAuth)
	pbsSrv.Handle("/admin/datastore/main/groups?ns=cluster-a", `[]`)
	env := withPBS(t, newTestEnv(t, newFixtureServer(t)), pbsSrv, "main")
	env.PBS.Namespace = "cluster-a"
	if _, err := configureCheck(t, "pbs-backup-age", "")(context.Background(), env); err != nil {
		t.Fatal(err)
	}
	if pbsSrv.Hits("/admin/datastore/main/groups?ns=cluster-a") != 1 {
		t.Fatal("namespace not sent")
	}
}
