package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thanhan92f1/pve-audit/internal/checks"
	"github.com/thanhan92f1/pve-audit/internal/config"
	"github.com/thanhan92f1/pve-audit/internal/pvetest"
)

const testAuth = "PVEAPIToken=audit@pve!ci=s3cr3t"

func fixture(name string) string { return filepath.Join("..", "checks", "testdata", name) }

func fixtureServer(t *testing.T) *pvetest.Server {
	t.Helper()
	srv := pvetest.New(t, testAuth)
	srv.HandleManifest(fixture("routes.txt"))
	return srv
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pve-audit.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func baseConfig(srv *pvetest.Server) string {
	return "server:\n  url: " + srv.URL + "\n  token_id: audit@pve!ci\n  fingerprint: " + srv.Fingerprint() + "\n" +
		"exclude:\n  tags: [no-audit]\n"
}

func env(vars map[string]string) func(string) string {
	return func(k string) string { return vars[k] }
}

func run(t *testing.T, getenv func(string) string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Main(args, &out, &errOut, getenv)
	return code, out.String(), errOut.String()
}

func TestRunJSONAgainstFakeServer(t *testing.T) {
	srv := fixtureServer(t)
	cfg := writeConfig(t, baseConfig(srv))
	code, out, errOut := run(t, env(map[string]string{"PVE_AUDIT_TOKEN_SECRET": "s3cr3t"}),
		"run", "-c", cfg, "-format", "json", "-checks", "backup-age,guest-agent")
	if code != 2 {
		t.Fatalf("exit code = %d, want 2 (critical findings); stderr: %s", code, errOut)
	}
	var rep struct {
		Summary struct {
			Critical int `json:"critical"`
			Warning  int `json:"warning"`
		} `json:"summary"`
		Checks []struct {
			ID string `json:"id"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(rep.Checks) != 2 || rep.Checks[0].ID != "backup-age" || rep.Checks[1].ID != "guest-agent" {
		t.Fatalf("checks = %+v", rep.Checks)
	}
	// The CLI uses the real clock, so every fixture backup is far older
	// than critical_after: 100, 101 and 200 are stale and 102 has none
	// (4 critical); guest-agent adds 2 warnings.
	if rep.Summary.Critical != 4 || rep.Summary.Warning != 2 {
		t.Fatalf("summary = %+v", rep.Summary)
	}
	if strings.Contains(out+errOut, "s3cr3t") {
		t.Fatal("secret appears in output")
	}
}

func TestFailOnAndSecretFile(t *testing.T) {
	srv := fixtureServer(t)
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "token")
	if err := os.WriteFile(secretFile, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := writeConfig(t, baseConfig(srv)+"fail_on: never\nserver_extra_placeholder: 1\n")
	if code, _, _ := run(t, env(nil), "-c", cfg); code != 3 {
		t.Fatalf("unknown key must be rejected with exit 3, got %d", code)
	}

	body := strings.Replace(baseConfig(srv), "  token_id:", "  token_secret_file: "+secretFile+"\n  token_id:", 1)
	cfg = writeConfig(t, body+"fail_on: never\n")
	code, out, errOut := run(t, env(nil), "-c", cfg, "-checks", "guest-agent")
	if code != 0 {
		t.Fatalf("fail_on never: exit %d; stderr %s", code, errOut)
	}
	if !strings.Contains(out, "QEMU guest agent is not enabled") {
		t.Fatalf("table output missing finding:\n%s", out)
	}
	if code, _, _ := run(t, env(nil), "-c", cfg, "-checks", "guest-agent", "-fail-on", "warning"); code != 1 {
		t.Fatalf("-fail-on warning: exit %d, want 1", code)
	}
}

func TestOutputFileIsWrittenAtomically(t *testing.T) {
	srv := fixtureServer(t)
	cfg := writeConfig(t, baseConfig(srv))
	outFile := filepath.Join(t.TempDir(), "pve_audit.prom")
	code, stdout, errOut := run(t, env(map[string]string{"PVE_AUDIT_TOKEN_SECRET": "s3cr3t"}),
		"-c", cfg, "-checks", "guest-agent", "-format", "prometheus", "-o", outFile, "-fail-on", "critical")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if stdout != "" {
		t.Fatalf("stdout must be empty when -o is used, got %q", stdout)
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `pve_audit_findings{check="guest-agent",severity="warning"} 2`) {
		t.Fatalf("unexpected file content:\n%s", data)
	}
	entries, _ := os.ReadDir(filepath.Dir(outFile))
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
}

func TestErrors(t *testing.T) {
	srv := fixtureServer(t)
	cfg := writeConfig(t, baseConfig(srv))
	cases := []struct {
		name string
		env  map[string]string
		args []string
		want string
	}{
		{"missing secret", nil, []string{"-c", cfg}, "PVE_AUDIT_TOKEN_SECRET"},
		{"missing config", nil, []string{"-c", filepath.Join(t.TempDir(), "nope.yaml")}, "config"},
		{"bad format", nil, []string{"-c", cfg, "-format", "xml"}, "unknown format"},
		{"unknown check", map[string]string{"PVE_AUDIT_TOKEN_SECRET": "s3cr3t"}, []string{"-c", cfg, "-checks", "nope"}, "unknown check"},
		{"bad fail-on", map[string]string{"PVE_AUDIT_TOKEN_SECRET": "s3cr3t"}, []string{"-c", cfg, "-fail-on", "sometimes"}, "fail-on"},
		{"unknown command", nil, []string{"frobnicate"}, "unknown command"},
		{"extra argument", nil, []string{"run", "-c", cfg, "extra"}, "unexpected argument"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, errOut := run(t, env(tc.env), tc.args...)
			if code != 3 {
				t.Fatalf("exit %d, want 3", code)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Fatalf("stderr %q does not mention %q", errOut, tc.want)
			}
		})
	}
}

func TestCheckFailureGivesExit3(t *testing.T) {
	srv := pvetest.New(t, testAuth)
	srv.HandleRaw("/cluster/resources", 403, `{"data":null}`)
	cfg := writeConfig(t, baseConfig(srv))
	code, out, _ := run(t, env(map[string]string{"PVE_AUDIT_TOKEN_SECRET": "s3cr3t"}), "-c", cfg, "-checks", "guest-agent")
	if code != 3 {
		t.Fatalf("exit %d, want 3", code)
	}
	if !strings.Contains(out, "ERROR guest-agent") {
		t.Fatalf("report should list the failed check:\n%s", out)
	}
}

func TestChecksVersionValidate(t *testing.T) {
	code, out, _ := run(t, env(nil), "checks")
	if code != 0 {
		t.Fatalf("checks exit %d", code)
	}
	for _, id := range []string{"backup-age", "backup-coverage", "snapshot-age", "guest-agent", "disk-options",
		"ha-protection", "node-status", "storage-usage", "pending-updates", "repositories", "certificates",
		"pbs-backup-age", "pbs-verify"} {
		if !strings.Contains(out, id) {
			t.Errorf("checks output lacks %s", id)
		}
	}
	if code, out, _ := run(t, env(nil), "version"); code != 0 || !strings.HasPrefix(out, "pve-audit ") {
		t.Errorf("version: %d %q", code, out)
	}
	srv := fixtureServer(t)
	cfg := writeConfig(t, baseConfig(srv)+"checks:\n  ha-protection:\n    enabled: false\n")
	code, out, errOut := run(t, env(map[string]string{"PVE_AUDIT_TOKEN_SECRET": "s3cr3t"}), "validate", "-c", cfg)
	if code != 0 || !strings.Contains(out, "configuration OK") || strings.Contains(out, "ha-protection") {
		t.Fatalf("validate: %d %q %q", code, out, errOut)
	}
	if srv.Hits("/cluster/resources") != 0 {
		t.Fatal("validate must not contact the server")
	}
	if code, out, _ := run(t, env(nil), "help"); code != 0 || !strings.Contains(out, "Exit status") {
		t.Errorf("help: %d", code)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "pve-audit.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checks.Configure(checks.Settings{Options: cfg.Checks, PBSConfigured: cfg.PBS != nil}); err != nil {
		t.Fatal(err)
	}
}

func TestFullRunWithPBS(t *testing.T) {
	srv := fixtureServer(t)
	pbsSrv := pvetest.New(t, "PBSAPIToken=audit@pbs!ci:pbs-s3cr3t")
	pbsSrv.HandleManifest(fixture("pbs_routes.txt"))
	cfg := writeConfig(t, baseConfig(srv)+
		"pbs:\n  url: "+pbsSrv.URL+"\n  token_id: audit@pbs!ci\n  fingerprint: "+pbsSrv.Fingerprint()+"\n  datastores: [main, offsite]\n")
	vars := map[string]string{"PVE_AUDIT_TOKEN_SECRET": "s3cr3t", "PBS_AUDIT_TOKEN_SECRET": "pbs-s3cr3t"}
	code, out, errOut := run(t, env(vars), "-c", cfg, "-format", "json")
	if code != 2 {
		t.Fatalf("exit %d, want 2; stderr: %s\n%s", code, errOut, out)
	}
	var rep struct {
		Summary struct {
			Checks       int `json:"checks"`
			FailedChecks int `json:"failed_checks"`
		} `json:"summary"`
		Checks []struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Summary.FailedChecks != 0 {
		t.Fatalf("checks failed: %+v", rep.Checks)
	}
	got := map[string]bool{}
	for _, c := range rep.Checks {
		got[c.ID] = true
	}
	for _, id := range []string{"pbs-backup-age", "pbs-verify", "certificates", "repositories", "storage-usage", "node-status"} {
		if !got[id] {
			t.Errorf("check %s did not run", id)
		}
	}
	if rep.Summary.Checks != 13 {
		t.Errorf("ran %d checks, want 13", rep.Summary.Checks)
	}

	// Markdown and table renderings of the same run must work too.
	for _, format := range []string{"markdown", "table", "prometheus"} {
		if code, _, errOut := run(t, env(vars), "-c", cfg, "-format", format); code != 2 {
			t.Errorf("%s: exit %d: %s", format, code, errOut)
		}
	}
}

func TestPBSSecretMissing(t *testing.T) {
	srv := fixtureServer(t)
	cfg := writeConfig(t, baseConfig(srv)+"pbs:\n  url: https://pbs.example.com:8007\n  token_id: audit@pbs!ci\n  datastores: [main]\n")
	code, _, errOut := run(t, env(map[string]string{"PVE_AUDIT_TOKEN_SECRET": "s3cr3t"}), "-c", cfg)
	if code != 3 || !strings.Contains(errOut, "PBS_AUDIT_TOKEN_SECRET") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
}
