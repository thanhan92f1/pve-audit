package checks

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func optionsFromYAML(t *testing.T, doc string) map[string]yaml.Node {
	t.Helper()
	var m map[string]yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func ids(cs []Configured) string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.ID)
	}
	return strings.Join(out, ",")
}

func TestRegistryIsSortedAndComplete(t *testing.T) {
	all := All()
	if len(all) < 6 {
		t.Fatalf("only %d checks registered", len(all))
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].ID >= all[i].ID {
			t.Fatalf("All() not sorted: %s before %s", all[i-1].ID, all[i].ID)
		}
	}
	for _, d := range all {
		if d.Description == "" {
			t.Errorf("%s has no description", d.ID)
		}
		if _, _, err := d.configure(nil); err != nil {
			t.Errorf("%s: defaults are invalid: %v", d.ID, err)
		}
	}
}

func TestRegisterRejectsDuplicates(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate registration did not panic")
		}
	}()
	d, _ := Lookup("backup-age")
	Register(d)
}

func TestConfigure(t *testing.T) {
	defaults, err := Configure(Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ids(defaults), "backup-age") {
		t.Fatalf("defaults = %s", ids(defaults))
	}

	off, err := Configure(Settings{Options: optionsFromYAML(t, "guest-agent:\n  enabled: false\n")})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ids(off), "guest-agent") {
		t.Fatalf("disabled check still active: %s", ids(off))
	}

	only, err := Configure(Settings{
		Options: optionsFromYAML(t, "guest-agent:\n  enabled: false\n"),
		Only:    []string{"guest-agent", " snapshot-age "},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(only); got != "guest-agent,snapshot-age" {
		t.Fatalf("only = %s", got)
	}
}

func TestConfigureErrors(t *testing.T) {
	cases := map[string]Settings{
		"unknown check":  {Options: optionsFromYAML(t, "no-such-check: {}\n")},
		"unknown option": {Options: optionsFromYAML(t, "backup-age:\n  warn_afterr: 1d\n")},
		"bad enabled":    {Options: optionsFromYAML(t, "backup-age:\n  enabled: maybe\n")},
		"not a mapping":  {Options: optionsFromYAML(t, "backup-age: [1, 2]\n")},
		"bad severity":   {Options: optionsFromYAML(t, "guest-agent:\n  severity: urgent\n")},
		"unknown only":   {Only: []string{"nope"}},
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Configure(s)
			if err == nil {
				t.Fatal("expected error")
			}
			if strings.Contains(err.Error(), "checks.backupAgeOptions") {
				t.Errorf("error leaks Go type names: %v", err)
			}
		})
	}
}

func TestConfigureUnknownOptionMessage(t *testing.T) {
	_, err := Configure(Settings{Options: optionsFromYAML(t, "backup-age:\n  warn_afterr: 1d\n")})
	if err == nil || !strings.Contains(err.Error(), "checks.backup-age") || !strings.Contains(err.Error(), "warn_afterr") {
		t.Fatalf("unhelpful error: %v", err)
	}
}

func TestNullOptionsUseDefaults(t *testing.T) {
	if _, err := Configure(Settings{Options: optionsFromYAML(t, "backup-age:\n")}); err != nil {
		t.Fatal(err)
	}
}

func TestSeverityText(t *testing.T) {
	for _, s := range []Severity{Info, Warning, Critical} {
		b, err := s.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back Severity
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Errorf("round trip %s: %v %v", s, back, err)
		}
	}
	if _, err := Severity(0).MarshalText(); err == nil {
		t.Error("zero severity must not marshal")
	}
	if s, err := ParseSeverity("WARN"); err != nil || s != Warning {
		t.Errorf("ParseSeverity(WARN) = %v %v", s, err)
	}
}

func TestExitCode(t *testing.T) {
	rep := func(sevs ...Severity) Report {
		r := Report{Results: []Result{{ID: "x"}}}
		for _, s := range sevs {
			r.Results[0].Findings = append(r.Results[0].Findings, Finding{Severity: s})
		}
		return r
	}
	cases := []struct {
		r      Report
		failOn Severity
		want   int
	}{
		{rep(), Warning, ExitOK},
		{rep(Info), Warning, ExitOK},
		{rep(Info), Info, ExitWarning},
		{rep(Warning, Info), Warning, ExitWarning},
		{rep(Critical, Warning), Warning, ExitCritical},
		{rep(Warning), Critical, ExitOK},
		{rep(Critical), Critical + 1, ExitOK},
		{Report{Results: []Result{{ID: "x", Error: "boom"}}}, Warning, ExitError},
	}
	for i, tc := range cases {
		if got := tc.r.ExitCode(tc.failOn); got != tc.want {
			t.Errorf("case %d: exit %d, want %d", i, got, tc.want)
		}
	}
}

func TestHumanDuration(t *testing.T) {
	cases := map[string]string{
		"72h":    "3d",
		"52h":    "2d4h",
		"5h12m":  "5h12m",
		"5h":     "5h",
		"45m30s": "45m",
	}
	for in, want := range cases {
		d, _ := time.ParseDuration(in)
		if got := humanDuration(d); got != want {
			t.Errorf("humanDuration(%s) = %s, want %s", in, got, want)
		}
	}
}
