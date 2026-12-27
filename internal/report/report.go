// Package report renders an audit report as a text table, JSON, Markdown or
// the Prometheus text exposition format (for node_exporter's textfile
// collector).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/checks"
)

// Formats lists the supported output formats.
var Formats = []string{"table", "json", "markdown", "prometheus"}

// Render writes rep to w in the given format.
func Render(w io.Writer, rep checks.Report, format string) error {
	switch format {
	case "table", "":
		return Table(w, rep)
	case "json":
		return JSON(w, rep)
	case "markdown", "md":
		return Markdown(w, rep)
	case "prometheus", "prom":
		return Prometheus(w, rep)
	}
	return fmt.Errorf("unknown format %q (want %s)", format, strings.Join(Formats, ", "))
}

// clean makes API-provided text safe for one-line output: control
// characters (including newlines and terminal escape sequences) become
// spaces.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
}

func summaryLine(rep checks.Report) string {
	return fmt.Sprintf("%d critical, %d warning, %d info from %d checks (%d failed)",
		rep.Count(checks.Critical), rep.Count(checks.Warning), rep.Count(checks.Info),
		len(rep.Results), rep.Failed())
}

// Table renders an aligned, human-readable table.
func Table(w io.Writer, rep checks.Report) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	findings := rep.Findings()
	if len(findings) == 0 {
		fmt.Fprintln(tw, "No findings.")
	} else {
		fmt.Fprintln(tw, "SEVERITY\tCHECK\tNODE\tTARGET\tMESSAGE")
		for _, f := range findings {
			node := f.Node
			if node == "" {
				node = "-"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.Severity, f.Check, clean(node), clean(f.Target), clean(f.Message))
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, res := range rep.Results {
		if res.Error != "" {
			if _, err := fmt.Fprintf(w, "ERROR %s: %s\n", res.ID, clean(res.Error)); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintf(w, "\n%s\n", summaryLine(rep))
	return err
}

type jsonSummary struct {
	Critical     int `json:"critical"`
	Warning      int `json:"warning"`
	Info         int `json:"info"`
	Checks       int `json:"checks"`
	FailedChecks int `json:"failed_checks"`
}

type jsonReport struct {
	GeneratedAt time.Time       `json:"generated_at"`
	Summary     jsonSummary     `json:"summary"`
	Checks      []checks.Result `json:"checks"`
}

// JSON renders the full report as indented JSON.
func JSON(w io.Writer, rep checks.Report) error {
	out := jsonReport{
		GeneratedAt: rep.GeneratedAt,
		Summary: jsonSummary{
			Critical:     rep.Count(checks.Critical),
			Warning:      rep.Count(checks.Warning),
			Info:         rep.Count(checks.Info),
			Checks:       len(rep.Results),
			FailedChecks: rep.Failed(),
		},
		Checks: rep.Results,
	}
	if out.Checks == nil {
		out.Checks = []checks.Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func mdEscape(s string) string {
	s = clean(s)
	r := strings.NewReplacer(`\`, `\\`, "|", `\|`, "`", "\\`", "<", "&lt;", ">", "&gt;", "*", `\*`, "_", `\_`)
	return r.Replace(s)
}

// Markdown renders a report suitable for issues, wikis or CI summaries.
func Markdown(w io.Writer, rep checks.Report) error {
	var b strings.Builder
	b.WriteString("# Proxmox VE audit report\n\n")
	fmt.Fprintf(&b, "Generated %s. %s.\n\n", rep.GeneratedAt.Format(time.RFC3339), summaryLine(rep))

	findings := rep.Findings()
	b.WriteString("## Findings\n\n")
	if len(findings) == 0 {
		b.WriteString("No findings.\n\n")
	} else {
		b.WriteString("| Severity | Check | Node | Target | Message |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, f := range findings {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				f.Severity, mdEscape(f.Check), mdEscape(f.Node), mdEscape(f.Target), mdEscape(f.Message))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Checks\n\n")
	b.WriteString("| Check | Result | Description |\n")
	b.WriteString("| --- | --- | --- |\n")
	for _, res := range rep.Results {
		status := "ok"
		switch {
		case res.Error != "":
			status = "error: " + res.Error
		case len(res.Findings) == 1:
			status = "1 finding"
		case len(res.Findings) > 1:
			status = strconv.Itoa(len(res.Findings)) + " findings"
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", mdEscape(res.ID), mdEscape(status), mdEscape(res.Description))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// promLabel escapes a Prometheus label value.
func promLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// Prometheus renders metrics in the text exposition format. Series are
// aggregated so that no label set appears twice, which the textfile
// collector would reject.
func Prometheus(w io.Writer, rep checks.Report) error {
	var b strings.Builder
	sevs := []checks.Severity{checks.Critical, checks.Warning, checks.Info}

	b.WriteString("# HELP pve_audit_findings Number of findings per check and severity.\n")
	b.WriteString("# TYPE pve_audit_findings gauge\n")
	for _, res := range rep.Results {
		counts := map[checks.Severity]int{}
		for _, f := range res.Findings {
			counts[f.Severity]++
		}
		for _, s := range sevs {
			fmt.Fprintf(&b, "pve_audit_findings{check=\"%s\",severity=\"%s\"} %d\n", promLabel(res.ID), s, counts[s])
		}
	}

	b.WriteString("# HELP pve_audit_check_success Whether the check ran to completion (1) or failed (0).\n")
	b.WriteString("# TYPE pve_audit_check_success gauge\n")
	for _, res := range rep.Results {
		ok := 1
		if res.Error != "" {
			ok = 0
		}
		fmt.Fprintf(&b, "pve_audit_check_success{check=\"%s\"} %d\n", promLabel(res.ID), ok)
	}

	type key struct{ check, node, target, sev string }
	targets := map[key]int{}
	for _, f := range rep.Findings() {
		targets[key{f.Check, f.Node, f.Target, f.Severity.String()}]++
	}
	keys := make([]key, 0, len(targets))
	for k := range targets {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, c := keys[i], keys[j]
		if a.check != c.check {
			return a.check < c.check
		}
		if a.node != c.node {
			return a.node < c.node
		}
		if a.target != c.target {
			return a.target < c.target
		}
		return a.sev < c.sev
	})
	b.WriteString("# HELP pve_audit_target_findings Number of findings per check, node, target and severity.\n")
	b.WriteString("# TYPE pve_audit_target_findings gauge\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "pve_audit_target_findings{check=\"%s\",node=\"%s\",target=\"%s\",severity=\"%s\"} %d\n",
			promLabel(k.check), promLabel(k.node), promLabel(k.target), k.sev, targets[k])
	}

	b.WriteString("# HELP pve_audit_last_run_timestamp_seconds Unix time at which the audit finished.\n")
	b.WriteString("# TYPE pve_audit_last_run_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "pve_audit_last_run_timestamp_seconds %d\n", rep.GeneratedAt.Unix())

	_, err := io.WriteString(w, b.String())
	return err
}
