package checks

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/config"
	"github.com/thanhan92f1/pve-audit/internal/pve"
)

// guestFinding builds a finding about guest g.
func guestFinding(g pve.Resource, sev Severity, format string, args ...any) Finding {
	return newFinding(sev, g.Node, g.Label(), format, args...)
}

// humanDuration renders d compactly: "3d", "2d4h", "5h12m", "45m".
func humanDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	days := int64(d / (24 * time.Hour))
	hours := int64(d % (24 * time.Hour) / time.Hour)
	mins := int64(d % time.Hour / time.Minute)
	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf("%dd%dh", days, hours)
	case days > 0:
		return fmt.Sprintf("%dd", days)
	case hours > 0 && mins > 0:
		return fmt.Sprintf("%dh%dm", hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dm", mins)
}

// unixTime formats a Unix timestamp as RFC 3339 in UTC.
func unixTime(ts int64) string { return time.Unix(ts, 0).UTC().Format(time.RFC3339) }

// validateAges checks a warn/critical threshold pair.
func validateAges(warn, crit config.Duration) error {
	if warn <= 0 || crit <= 0 {
		return fmt.Errorf("warn_after and critical_after must be positive")
	}
	if crit < warn {
		return fmt.Errorf("critical_after (%s) must not be shorter than warn_after (%s)", crit, warn)
	}
	return nil
}

// ageSeverity classifies an age against thresholds; ok is false when the
// age is below the warning threshold.
func ageSeverity(age time.Duration, warn, crit config.Duration) (Severity, bool) {
	switch {
	case age >= crit.D():
		return Critical, true
	case age >= warn.D():
		return Warning, true
	}
	return 0, false
}

// stringSet builds a lookup set.
func stringSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

// compileAll compiles regular expressions, naming the option on error.
func compileAll(option string, patterns []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid regular expression %q: %w", option, p, err)
		}
		out = append(out, re)
	}
	return out, nil
}

func matchAny(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// hasAnyTag reports whether g has at least one of tags.
func hasAnyTag(g pve.Resource, tags []string) bool {
	for _, t := range tags {
		if g.HasTag(t) {
			return true
		}
	}
	return false
}

// joinComma joins items for messages.
func joinComma(items []string) string { return strings.Join(items, ", ") }
