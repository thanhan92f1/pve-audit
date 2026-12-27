package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const fullConfig = `
server:
  url: https://pve.example.com:8006
  token_id: audit@pve!readonly
  token_secret_file: /etc/pve-audit/token
  fingerprint: "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89"
  timeout: 20s
pbs:
  url: https://pbs.example.com:8007
  token_id: audit@pbs!readonly
  ca_file: /etc/pve-audit/pbs-ca.pem
  datastores: [main, offsite]
  namespace: cluster-a
exclude:
  vmids: [9000, 9001]
  tags: [no-audit]
  nodes: [pve-lab]
  templates: false
fail_on: critical
checks:
  backup-age:
    warn_after: 2d
    critical_after: 1w
  guest-agent:
    enabled: false
`

func TestParseFull(t *testing.T) {
	cfg, err := Parse([]byte(fullConfig))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Server.Timeout.D() != 20*time.Second {
		t.Errorf("timeout = %s", cfg.Server.Timeout)
	}
	if cfg.PBS == nil || cfg.PBS.URL != "https://pbs.example.com:8007" || len(cfg.PBS.Datastores) != 2 || cfg.PBS.Namespace != "cluster-a" {
		t.Errorf("pbs = %+v", cfg.PBS)
	}
	if cfg.Exclude.SkipTemplates() {
		t.Error("templates: false not honoured")
	}
	if len(cfg.Exclude.VMIDs) != 2 || cfg.Exclude.Nodes[0] != "pve-lab" {
		t.Errorf("exclude = %+v", cfg.Exclude)
	}
	if len(cfg.Checks) != 2 {
		t.Errorf("checks = %d entries", len(cfg.Checks))
	}
	if cfg.FailOn != "critical" {
		t.Errorf("fail_on = %q", cfg.FailOn)
	}
}

func TestParseMinimalDefaults(t *testing.T) {
	cfg, err := Parse([]byte("server:\n  url: https://192.0.2.10:8006\n  token_id: root@pam!audit\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Exclude.SkipTemplates() || cfg.PBS != nil {
		t.Errorf("defaults wrong: %+v", cfg)
	}
}

func TestParseErrors(t *testing.T) {
	base := "server:\n  url: https://pve.example.com:8006\n  token_id: audit@pve!ro\n"
	cases := map[string]string{
		"empty":            "",
		"unknown key":      base + "colour: blue\n",
		"secret in file":   base + "  token_secret: abc\n",
		"no url":           "server:\n  token_id: audit@pve!ro\n",
		"plain url":        "server:\n  url: pve.example.com\n  token_id: audit@pve!ro\n",
		"bad token id":     "server:\n  url: https://pve.example.com\n  token_id: audit\n",
		"insecure and pin": base + "  insecure_skip_verify: true\n  fingerprint: " + strings.Repeat("00", 32) + "\n",
		"bad fingerprint":  base + "  fingerprint: nothex\n",
		"bad timeout":      base + "  timeout: soon\n",
		"bad env name":     base + "  token_secret_env: 1BAD\n",
		"fail_on":          base + "fail_on: sometimes\n",
		"pbs no stores":    base + "pbs:\n  url: https://pbs.example.com:8007\n  token_id: a@pbs!b\n",
		"pbs bad store":    base + "pbs:\n  url: https://pbs.example.com:8007\n  token_id: a@pbs!b\n  datastores: ['../x']\n",
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(doc)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseDuration(t *testing.T) {
	ok := map[string]time.Duration{
		"36h":    36 * time.Hour,
		"7d":     7 * 24 * time.Hour,
		"1w":     7 * 24 * time.Hour,
		"1d12h":  36 * time.Hour,
		"1.5d":   36 * time.Hour,
		"90m":    90 * time.Minute,
		"2w3d4h": (17*24 + 4) * time.Hour,
		"0":      0,
	}
	for in, want := range ok {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "d", "5", "-1d", "3x", "1d-2h", "abc"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) accepted", in)
		}
	}
}

func TestResolveSecret(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "token")
	if err := os.WriteFile(file, []byte("  s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		return map[string]string{"PVE_AUDIT_TOKEN_SECRET": "from-env", "CUSTOM": "custom"}[k]
	}

	s, warns, err := Endpoint{TokenSecretFile: file}.ResolveSecret(DefaultPVESecretEnv, getenv)
	if err != nil || string(s) != "s3cr3t" || len(warns) != 0 {
		t.Fatalf("file: %q %v %v", string(s), warns, err)
	}
	s, _, err = Endpoint{}.ResolveSecret(DefaultPVESecretEnv, getenv)
	if err != nil || string(s) != "from-env" {
		t.Fatalf("default env: %q %v", string(s), err)
	}
	s, _, err = Endpoint{TokenSecretEnv: "CUSTOM"}.ResolveSecret(DefaultPVESecretEnv, getenv)
	if err != nil || string(s) != "custom" {
		t.Fatalf("custom env: %q %v", string(s), err)
	}
	if _, _, err := (Endpoint{}).ResolveSecret(DefaultPBSSecretEnv, getenv); err == nil || !strings.Contains(err.Error(), DefaultPBSSecretEnv) {
		t.Fatalf("missing env: %v", err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (Endpoint{TokenSecretFile: empty}).ResolveSecret(DefaultPVESecretEnv, getenv); err == nil {
		t.Fatal("empty secret file accepted")
	}
	if _, _, err := (Endpoint{TokenSecretFile: filepath.Join(dir, "missing")}).ResolveSecret(DefaultPVESecretEnv, getenv); err == nil {
		t.Fatal("missing secret file accepted")
	}
}

func TestResolveSecretWarnsAboutPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions only")
	}
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("s3cr3t"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	_, warns, err := Endpoint{TokenSecretFile: file}.ResolveSecret(DefaultPVESecretEnv, func(string) string { return "" })
	if err != nil || len(warns) != 1 || !strings.Contains(warns[0], "chmod 600") {
		t.Fatalf("warnings = %v, err = %v", warns, err)
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(fullConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path + ".missing"); err == nil {
		t.Fatal("missing file accepted")
	}
}
