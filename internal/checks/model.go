// Package checks contains the audit checks, the registry they register with
// and the runner that executes them.
//
// Every check is a small, independent unit: one file that calls Register in
// init with a Definition built by Define. A check receives an *Env (API
// access with per-run caching) and its own typed options decoded from the
// YAML configuration, and returns findings.
package checks

import (
	"fmt"
	"strings"
)

// Severity ranks findings. The zero value is invalid.
type Severity int

// Severity levels, in increasing order.
const (
	Info Severity = iota + 1
	Warning
	Critical
)

// String returns "info", "warning" or "critical".
func (s Severity) String() string {
	switch s {
	case Info:
		return "info"
	case Warning:
		return "warning"
	case Critical:
		return "critical"
	}
	return fmt.Sprintf("severity(%d)", int(s))
}

// ParseSeverity parses "info", "warning" or "critical" (case-insensitive).
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return Info, nil
	case "warning", "warn":
		return Warning, nil
	case "critical", "crit":
		return Critical, nil
	}
	return 0, fmt.Errorf("unknown severity %q (want info, warning or critical)", s)
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) {
	if s < Info || s > Critical {
		return nil, fmt.Errorf("invalid severity %d", int(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Finding is one problem reported by a check.
type Finding struct {
	Check    string   `json:"check"`
	Severity Severity `json:"severity"`
	Node     string   `json:"node,omitempty"`
	Target   string   `json:"target"`
	Message  string   `json:"message"`
}

func newFinding(sev Severity, node, target, format string, args ...any) Finding {
	return Finding{Severity: sev, Node: node, Target: target, Message: fmt.Sprintf(format, args...)}
}
