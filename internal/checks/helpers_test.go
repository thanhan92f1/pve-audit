package checks

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/thanhan92f1/pve-audit/internal/apiclient"
	"github.com/thanhan92f1/pve-audit/internal/pve"
	"github.com/thanhan92f1/pve-audit/internal/pvetest"
)

const testAuth = "PVEAPIToken=audit@pve!ci=s3cr3t"

// fixedNow is 2026-01-15T12:00:00Z; fixture timestamps are relative to it.
var fixedNow = time.Unix(1768478400, 0).UTC()

func fixture(name string) string { return filepath.Join("testdata", name) }

// newFixtureServer serves the shared cluster fixture set.
func newFixtureServer(t *testing.T) *pvetest.Server {
	t.Helper()
	srv := pvetest.New(t, testAuth)
	srv.HandleFile("/cluster/resources", fixture("cluster_resources.json"))
	srv.HandleFile("/cluster/backup-info/not-backed-up", fixture("not_backed_up.json"))
	srv.HandleFile("/cluster/ha/resources", fixture("ha_resources.json"))
	srv.HandleFile("/nodes/pve1/storage/pbs-main/content?content=backup", fixture("backups_pve1_pbs-main.json"))
	srv.HandleFile("/nodes/pve1/storage/local/content?content=backup", fixture("backups_pve1_local.json"))
	srv.HandleFile("/nodes/pve2/storage/local/content?content=backup", fixture("backups_pve2_local.json"))
	for _, g := range []struct{ node, kind, id string }{
		{"pve1", "qemu", "100"}, {"pve1", "qemu", "101"}, {"pve2", "qemu", "102"}, {"pve2", "lxc", "200"},
	} {
		base := "/nodes/" + g.node + "/" + g.kind + "/" + g.id
		srv.HandleFile(base+"/config", fixture("config_"+g.kind+"_"+g.id+".json"))
		srv.HandleFile(base+"/snapshot", fixture("snapshots_"+g.kind+"_"+g.id+".json"))
	}
	return srv
}

func newTestEnv(t *testing.T, srv *pvetest.Server) *Env {
	t.Helper()
	api, err := apiclient.New(apiclient.Options{
		BaseURL:   srv.URL,
		Scheme:    "PVEAPIToken",
		TokenID:   "audit@pve!ci",
		Separator: "=",
		Secret:    "s3cr3t",
		TLS:       apiclient.TLSOptions{Fingerprint: srv.Fingerprint()},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Env{
		PVE:     pve.New(api),
		Exclude: Exclude{Templates: true, Tags: []string{"no-audit"}},
		Now:     func() time.Time { return fixedNow },
	}
}

// configureCheck builds the runner of check id from a YAML options snippet.
func configureCheck(t *testing.T, id, opts string) Runner {
	t.Helper()
	def, ok := Lookup(id)
	if !ok {
		t.Fatalf("check %s is not registered", id)
	}
	var node *yaml.Node
	if strings.TrimSpace(opts) != "" {
		var doc yaml.Node
		if err := yaml.Unmarshal([]byte(opts), &doc); err != nil {
			t.Fatalf("bad test YAML: %v", err)
		}
		node = &doc
	}
	_, run, err := def.configure(node)
	if err != nil {
		t.Fatalf("configure %s: %v", id, err)
	}
	return run
}

// want describes an expected finding: exact severity and target, and a
// substring of the message.
type want struct {
	sev    Severity
	target string
	msg    string
}

func runAndCompare(t *testing.T, env *Env, id, opts string, expected []want) []Finding {
	t.Helper()
	got, err := configureCheck(t, id, opts)(context.Background(), env)
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	SortFindings(got)
	if len(got) != len(expected) {
		t.Fatalf("%s: got %d findings, want %d:\n%s", id, len(got), len(expected), dump(got))
	}
	for i, w := range expected {
		f := got[i]
		if f.Severity != w.sev || f.Target != w.target || !strings.Contains(f.Message, w.msg) {
			t.Errorf("%s finding %d = %s %s %q; want %s %s ~%q", id, i, f.Severity, f.Target, f.Message, w.sev, w.target, w.msg)
		}
	}
	return got
}

func dump(fs []Finding) string {
	var sb strings.Builder
	for _, f := range fs {
		sb.WriteString("  " + f.Severity.String() + " " + f.Node + " " + f.Target + ": " + f.Message + "\n")
	}
	return sb.String()
}

func yamlNode(t *testing.T, s string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(s), &doc); err != nil {
		t.Fatalf("bad test YAML: %v", err)
	}
	return &doc
}
