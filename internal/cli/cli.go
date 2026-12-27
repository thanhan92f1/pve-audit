// Package cli implements the pve-audit command line interface.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/apiclient"
	"github.com/thanhan92f1/pve-audit/internal/checks"
	"github.com/thanhan92f1/pve-audit/internal/config"
	"github.com/thanhan92f1/pve-audit/internal/pbs"
	"github.com/thanhan92f1/pve-audit/internal/pve"
	"github.com/thanhan92f1/pve-audit/internal/report"
)

// Version is set at build time with -ldflags "-X .../internal/cli.Version=...".
var Version = "dev"

func version() string {
	if Version != "dev" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return Version
}

const usage = `pve-audit - read-only audit of a Proxmox VE cluster

Usage:
  pve-audit [run] [flags]    run the enabled checks and print a report
  pve-audit checks           list the available checks
  pve-audit validate [-c f]  validate the configuration without connecting
  pve-audit version          print the version

Run flags:
  -c, -config FILE    configuration file (default $PVE_AUDIT_CONFIG or pve-audit.yaml)
  -f, -format FMT     table, json, markdown or prometheus (default table)
  -o, -output FILE    write the report to FILE atomically instead of stdout
  -checks LIST        comma-separated check ids to run (overrides enabled)
  -fail-on LEVEL      info, warning, critical or never (default from config, else warning)
  -timeout DURATION   overall time limit (default 5m)

Exit status: 0 no findings at or above -fail-on, 1 warning, 2 critical,
3 error (bad configuration, API unreachable or a check failed).
`

// Main runs the CLI and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	cmd := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "run":
		return runCmd(args, stdout, stderr, getenv)
	case "checks":
		return checksCmd(stdout)
	case "validate":
		return validateCmd(args, stdout, stderr, getenv)
	case "version":
		fmt.Fprintf(stdout, "pve-audit %s\n", version())
		return 0
	case "help":
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "pve-audit: unknown command %q\n\n%s", cmd, usage)
	return checks.ExitError
}

type runFlags struct {
	config  string
	format  string
	output  string
	only    string
	failOn  string
	timeout time.Duration
}

func parseFlags(name string, args []string, stderr io.Writer, getenv func(string) string) (*runFlags, error) {
	f := &runFlags{}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	defConfig := getenv("PVE_AUDIT_CONFIG")
	if defConfig == "" {
		defConfig = "pve-audit.yaml"
	}
	fs.StringVar(&f.config, "config", defConfig, "configuration file")
	fs.StringVar(&f.config, "c", defConfig, "configuration file (shorthand)")
	fs.StringVar(&f.format, "format", "table", "output format")
	fs.StringVar(&f.format, "f", "table", "output format (shorthand)")
	fs.StringVar(&f.output, "output", "", "output file")
	fs.StringVar(&f.output, "o", "", "output file (shorthand)")
	fs.StringVar(&f.only, "checks", "", "comma-separated check ids")
	fs.StringVar(&f.failOn, "fail-on", "", "minimum severity that fails the run")
	fs.DurationVar(&f.timeout, "timeout", 5*time.Minute, "overall time limit")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return f, nil
}

func failOnLevel(flagValue, configValue string) (checks.Severity, error) {
	v := flagValue
	if v == "" {
		v = configValue
	}
	if v == "" {
		return checks.Warning, nil
	}
	if strings.EqualFold(v, "never") {
		return checks.Critical + 1, nil
	}
	return checks.ParseSeverity(v)
}

func checksCmd(stdout io.Writer) int {
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "CHECK\tDEFAULT\tDESCRIPTION")
	for _, d := range checks.All() {
		state := "on"
		if !d.DefaultEnabled {
			state = "off"
		}
		if d.RequiresPBS {
			state += " (needs pbs)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", d.ID, state, d.Description)
	}
	if err := tw.Flush(); err != nil {
		return checks.ExitError
	}
	return 0
}

// setup is a loaded configuration with ready-to-run checks and API clients.
type setup struct {
	plan   []checks.Configured
	failOn checks.Severity
	env    *checks.Env
}

func prepare(f *runFlags, stderr io.Writer, getenv func(string) string) (*setup, error) {
	cfg, err := config.Load(f.config)
	if err != nil {
		return nil, err
	}
	var only []string
	if f.only != "" {
		only = strings.Split(f.only, ",")
	}
	plan, err := checks.Configure(checks.Settings{
		Options:       cfg.Checks,
		Only:          only,
		PBSConfigured: cfg.PBS != nil,
	})
	if err != nil {
		return nil, err
	}
	failOn, err := failOnLevel(f.failOn, cfg.FailOn)
	if err != nil {
		return nil, fmt.Errorf("fail-on: %w", err)
	}

	pveAPI, err := newAPI(cfg.Server, "PVEAPIToken", "=", config.DefaultPVESecretEnv, stderr, getenv)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	env := &checks.Env{
		PVE:     pve.New(pveAPI),
		Exclude: buildExclude(cfg.Exclude),
	}
	if cfg.PBS != nil {
		pbsAPI, err := newAPI(cfg.PBS.Endpoint, "PBSAPIToken", ":", config.DefaultPBSSecretEnv, stderr, getenv)
		if err != nil {
			return nil, fmt.Errorf("pbs: %w", err)
		}
		env.PBS = &checks.PBSTarget{Client: pbs.New(pbsAPI), Datastores: cfg.PBS.Datastores, Namespace: cfg.PBS.Namespace}
	}
	return &setup{plan: plan, failOn: failOn, env: env}, nil
}

func buildExclude(e config.Exclude) checks.Exclude {
	ex := checks.Exclude{
		VMIDs:     map[int64]bool{},
		Nodes:     map[string]bool{},
		Tags:      e.Tags,
		Templates: e.SkipTemplates(),
	}
	for _, id := range e.VMIDs {
		ex.VMIDs[id] = true
	}
	for _, n := range e.Nodes {
		ex.Nodes[n] = true
	}
	return ex
}

func newAPI(ep config.Endpoint, scheme, sep, defaultEnv string, stderr io.Writer, getenv func(string) string) (*apiclient.Client, error) {
	secret, warnings, err := ep.ResolveSecret(defaultEnv, getenv)
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		fmt.Fprintf(stderr, "pve-audit: warning: %s\n", w)
	}
	if ep.InsecureSkipVerify {
		fmt.Fprintf(stderr, "pve-audit: warning: TLS verification is disabled for %s; prefer fingerprint or ca_file\n", ep.URL)
	}
	return apiclient.New(apiclient.Options{
		BaseURL:   ep.URL,
		Scheme:    scheme,
		TokenID:   ep.TokenID,
		Separator: sep,
		Secret:    secret,
		TLS: apiclient.TLSOptions{
			CAFile:             ep.CAFile,
			Fingerprint:        ep.Fingerprint,
			InsecureSkipVerify: ep.InsecureSkipVerify,
		},
		Timeout:   ep.Timeout.D(),
		UserAgent: "pve-audit/" + version(),
	})
}

func runCmd(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	f, err := parseFlags("run", args, stderr, getenv)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "pve-audit: %v\n", err)
		return checks.ExitError
	}
	if err := report.Render(io.Discard, checks.Report{}, f.format); err != nil {
		fmt.Fprintf(stderr, "pve-audit: %v\n", err)
		return checks.ExitError
	}
	s, err := prepare(f, stderr, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "pve-audit: %v\n", err)
		return checks.ExitError
	}
	if len(s.plan) == 0 {
		fmt.Fprintln(stderr, "pve-audit: no checks enabled")
		return checks.ExitError
	}

	ctx, cancel := context.WithTimeout(context.Background(), f.timeout)
	defer cancel()
	rep := checks.Run(ctx, s.env, s.plan)

	if err := writeReport(f.output, stdout, rep, f.format); err != nil {
		fmt.Fprintf(stderr, "pve-audit: %v\n", err)
		return checks.ExitError
	}
	return rep.ExitCode(s.failOn)
}

func validateCmd(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	f, err := parseFlags("validate", args, stderr, getenv)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "pve-audit: %v\n", err)
		return checks.ExitError
	}
	s, err := prepare(f, stderr, getenv)
	if err != nil {
		fmt.Fprintf(stderr, "pve-audit: %v\n", err)
		return checks.ExitError
	}
	ids := make([]string, 0, len(s.plan))
	for _, c := range s.plan {
		ids = append(ids, c.ID)
	}
	fmt.Fprintf(stdout, "configuration OK; %d checks enabled: %s\n", len(ids), strings.Join(ids, ", "))
	return 0
}

// writeReport renders to stdout, or atomically replaces path so that a
// textfile collector never reads a half-written file.
func writeReport(path string, stdout io.Writer, rep checks.Report, format string) error {
	if path == "" || path == "-" {
		return report.Render(stdout, rep, format)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := report.Render(tmp, rep, format); err != nil {
		tmp.Close()
		return err
	}
	if err := chmodReport(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// chmodReport makes the report world-readable for collectors running as
// another user. Windows has no such permission bits.
func chmodReport(f *os.File) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	return f.Chmod(0o644)
}
