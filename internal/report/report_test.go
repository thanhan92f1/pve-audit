package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/checks"
)

func sampleReport() checks.Report {
	return checks.Report{
		GeneratedAt: time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC),
		Results: []checks.Result{
			{ID: "backup-age", Description: "Old backups", Findings: []checks.Finding{
				{Check: "backup-age", Severity: checks.Warning, Node: "pve1", Target: "qemu/101 (db01)", Message: "newest backup is 3d old"},
				{Check: "backup-age", Severity: checks.Critical, Node: "pve2", Target: "qemu/102 (scratch)", Message: "no backup found"},
			}},
			{ID: "snapshot-age", Description: "Old snapshots", Findings: []checks.Finding{
				{Check: "snapshot-age", Severity: checks.Warning, Node: "pve2", Target: "qemu/102 (scratch)", Message: `snapshot "a" is 9d old`},
				{Check: "snapshot-age", Severity: checks.Warning, Node: "pve2", Target: "qemu/102 (scratch)", Message: `snapshot "b|c" is 8d old` + "\n\x1b[31mred"},
			}},
			{ID: "guest-agent", Description: "Agent", Findings: []checks.Finding{}},
			{ID: "certificates", Description: "Certs", Findings: []checks.Finding{}, Error: "GET /nodes/pve1/certificates/info: 403 Forbidden"},
		},
	}
}

func render(t *testing.T, format string, rep checks.Report) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(&buf, rep, format); err != nil {
		t.Fatalf("Render(%s): %v", format, err)
	}
	return buf.String()
}

func TestTable(t *testing.T) {
	out := render(t, "table", sampleReport())
	lines := strings.Split(out, "\n")
	if !strings.HasPrefix(lines[0], "SEVERITY") {
		t.Fatalf("missing header:\n%s", out)
	}
	if !strings.HasPrefix(lines[1], "critical") {
		t.Fatalf("critical findings must come first:\n%s", out)
	}
	for _, want := range []string{"ERROR certificates: GET /nodes/pve1/certificates/info: 403 Forbidden", "1 critical, 3 warning, 0 info from 4 checks (1 failed)"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("control characters must be stripped")
	}
	if got := render(t, "table", checks.Report{}); !strings.HasPrefix(got, "No findings.") {
		t.Errorf("empty report: %q", got)
	}
}

func TestJSON(t *testing.T) {
	out := render(t, "json", sampleReport())
	var parsed struct {
		GeneratedAt time.Time `json:"generated_at"`
		Summary     struct {
			Critical     int `json:"critical"`
			Warning      int `json:"warning"`
			Checks       int `json:"checks"`
			FailedChecks int `json:"failed_checks"`
		} `json:"summary"`
		Checks []struct {
			ID       string `json:"id"`
			Error    string `json:"error"`
			Findings []struct {
				Severity string `json:"severity"`
				Target   string `json:"target"`
			} `json:"findings"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if parsed.Summary.Critical != 1 || parsed.Summary.Warning != 3 || parsed.Summary.Checks != 4 || parsed.Summary.FailedChecks != 1 {
		t.Errorf("summary = %+v", parsed.Summary)
	}
	if parsed.Checks[0].Findings[0].Severity != "warning" {
		t.Errorf("severity should be a string, got %+v", parsed.Checks[0].Findings[0])
	}
	if parsed.Checks[3].Error == "" {
		t.Error("check error missing")
	}
	if !strings.Contains(render(t, "json", checks.Report{}), `"checks": []`) {
		t.Error("empty report must encode checks as []")
	}
}

func TestMarkdown(t *testing.T) {
	out := render(t, "markdown", sampleReport())
	for _, want := range []string{
		"# Proxmox VE audit report",
		"| critical | backup-age | pve2 | qemu/102 (scratch) | no backup found |",
		`snapshot "b\|c" is 8d old`,
		"| guest-agent | ok | Agent |",
		"| backup-age | 2 findings | Old backups |",
		"| certificates | error: GET /nodes/pve1/certificates/info: 403 Forbidden | Certs |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown lacks %q:\n%s", want, out)
		}
	}
}

func TestPrometheus(t *testing.T) {
	out := render(t, "prometheus", sampleReport())
	for _, want := range []string{
		`pve_audit_findings{check="backup-age",severity="critical"} 1`,
		`pve_audit_findings{check="guest-agent",severity="warning"} 0`,
		`pve_audit_check_success{check="certificates"} 0`,
		`pve_audit_check_success{check="backup-age"} 1`,
		`pve_audit_target_findings{check="snapshot-age",node="pve2",target="qemu/102 (scratch)",severity="warning"} 2`,
		"pve_audit_last_run_timestamp_seconds 1768478400",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("prometheus output lacks %q:\n%s", want, out)
		}
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		series := line[:strings.LastIndexByte(line, ' ')]
		if seen[series] {
			t.Errorf("duplicate series %s", series)
		}
		seen[series] = true
	}
}

func TestPromLabelEscaping(t *testing.T) {
	if got := promLabel("a\"b\\c\nd"); got != `a\"b\\c\nd` {
		t.Errorf("promLabel = %q", got)
	}
}

func TestUnknownFormat(t *testing.T) {
	if err := Render(&bytes.Buffer{}, checks.Report{}, "xml"); err == nil {
		t.Fatal("expected error")
	}
}
