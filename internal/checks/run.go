package checks

import (
	"context"
	"sort"
	"time"
)

// Result is the outcome of one check.
type Result struct {
	ID          string        `json:"id"`
	Description string        `json:"description"`
	Findings    []Finding     `json:"findings"`
	Error       string        `json:"error,omitempty"`
	Duration    time.Duration `json:"-"`
}

// Report is the outcome of a run.
type Report struct {
	GeneratedAt time.Time `json:"generated_at"`
	Results     []Result  `json:"checks"`
}

// Run executes checks sequentially. A failing check does not stop the run;
// its error is recorded in its Result.
func Run(ctx context.Context, env *Env, checks []Configured) Report {
	rep := Report{Results: make([]Result, 0, len(checks))}
	for _, c := range checks {
		start := time.Now()
		res := Result{ID: c.ID, Description: c.Description, Findings: []Finding{}}
		findings, err := c.run(ctx, env)
		if err != nil {
			res.Error = err.Error()
		}
		for _, f := range findings {
			f.Check = c.ID
			res.Findings = append(res.Findings, f)
		}
		SortFindings(res.Findings)
		res.Duration = time.Since(start)
		rep.Results = append(rep.Results, res)
	}
	rep.GeneratedAt = env.now().UTC()
	return rep
}

// SortFindings orders findings by severity (highest first), then check,
// node, target and message.
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.Check != b.Check {
			return a.Check < b.Check
		}
		if a.Node != b.Node {
			return a.Node < b.Node
		}
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Message < b.Message
	})
}

// Findings returns all findings of the report, sorted.
func (r Report) Findings() []Finding {
	var out []Finding
	for _, res := range r.Results {
		out = append(out, res.Findings...)
	}
	SortFindings(out)
	return out
}

// Count returns the number of findings with severity s.
func (r Report) Count(s Severity) int {
	n := 0
	for _, res := range r.Results {
		for _, f := range res.Findings {
			if f.Severity == s {
				n++
			}
		}
	}
	return n
}

// Failed returns the number of checks that could not complete.
func (r Report) Failed() int {
	n := 0
	for _, res := range r.Results {
		if res.Error != "" {
			n++
		}
	}
	return n
}

// Exit codes returned by ExitCode.
const (
	ExitOK       = 0
	ExitWarning  = 1
	ExitCritical = 2
	ExitError    = 3
)

// ExitCode maps the report to a process exit code. Findings below failOn do
// not count; failOn values above Critical mean "never fail on findings".
// A check that failed to run makes the audit incomplete and yields ExitError.
func (r Report) ExitCode(failOn Severity) int {
	if r.Failed() > 0 {
		return ExitError
	}
	highest := Severity(0)
	for _, res := range r.Results {
		for _, f := range res.Findings {
			if f.Severity > highest {
				highest = f.Severity
			}
		}
	}
	if highest == 0 || highest < failOn {
		return ExitOK
	}
	if highest == Critical {
		return ExitCritical
	}
	return ExitWarning
}
