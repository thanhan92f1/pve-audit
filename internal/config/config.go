// Package config loads and validates the pve-audit YAML configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/thanhan92f1/pve-audit/internal/apiclient"
)

// Default environment variables for token secrets.
const (
	DefaultPVESecretEnv = "PVE_AUDIT_TOKEN_SECRET"
	DefaultPBSSecretEnv = "PBS_AUDIT_TOKEN_SECRET"
)

// Config is the top-level configuration file.
type Config struct {
	Server  Endpoint             `yaml:"server"`
	PBS     *PBS                 `yaml:"pbs"`
	Exclude Exclude              `yaml:"exclude"`
	FailOn  string               `yaml:"fail_on"`
	Checks  map[string]yaml.Node `yaml:"checks"`
}

// Endpoint describes how to reach and authenticate to an API server. The
// token secret itself is never part of the file: it is read from
// TokenSecretFile or from the environment variable TokenSecretEnv.
type Endpoint struct {
	URL                string   `yaml:"url"`
	TokenID            string   `yaml:"token_id"`
	TokenSecretFile    string   `yaml:"token_secret_file"`
	TokenSecretEnv     string   `yaml:"token_secret_env"`
	CAFile             string   `yaml:"ca_file"`
	Fingerprint        string   `yaml:"fingerprint"`
	InsecureSkipVerify bool     `yaml:"insecure_skip_verify"`
	Timeout            Duration `yaml:"timeout"`
}

// PBS configures the optional Proxmox Backup Server checks.
type PBS struct {
	Endpoint   `yaml:",inline"`
	Datastores []string `yaml:"datastores"`
	Namespace  string   `yaml:"namespace"`
}

// Exclude lists guests and nodes that no check should report on.
type Exclude struct {
	VMIDs []int64  `yaml:"vmids"`
	Tags  []string `yaml:"tags"`
	Nodes []string `yaml:"nodes"`
	// Templates excludes guest templates; it defaults to true.
	Templates *bool `yaml:"templates"`
}

// SkipTemplates reports whether templates are excluded (default true).
func (e Exclude) SkipTemplates() bool { return e.Templates == nil || *e.Templates }

var (
	tokenIDRe   = regexp.MustCompile(`^[^\s@!]+@[^\s@!]+![A-Za-z][A-Za-z0-9._-]*$`)
	datastoreRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)
	envNameRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Load reads and validates the configuration file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

// Parse decodes and validates a configuration document. Unknown keys are
// rejected so that typos do not silently disable a setting.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("configuration is empty")
		}
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks values that YAML decoding cannot.
func (c *Config) Validate() error {
	if err := c.Server.validate("server"); err != nil {
		return err
	}
	if c.PBS != nil {
		if err := c.PBS.validate("pbs"); err != nil {
			return err
		}
		if len(c.PBS.Datastores) == 0 {
			return errors.New("pbs.datastores: at least one datastore is required")
		}
		for _, ds := range c.PBS.Datastores {
			if !datastoreRe.MatchString(ds) {
				return fmt.Errorf("pbs.datastores: invalid datastore name %q", ds)
			}
		}
	}
	switch strings.ToLower(c.FailOn) {
	case "", "info", "warning", "critical", "never":
	default:
		return fmt.Errorf("fail_on: must be info, warning, critical or never (got %q)", c.FailOn)
	}
	return nil
}

func (e Endpoint) validate(section string) error {
	if strings.TrimSpace(e.URL) == "" {
		return fmt.Errorf("%s.url is required", section)
	}
	if !strings.HasPrefix(e.URL, "https://") && !strings.HasPrefix(e.URL, "http://") {
		return fmt.Errorf("%s.url must start with https://", section)
	}
	if !tokenIDRe.MatchString(e.TokenID) {
		return fmt.Errorf("%s.token_id must look like user@realm!tokenname (got %q)", section, e.TokenID)
	}
	if e.TokenSecretEnv != "" && !envNameRe.MatchString(e.TokenSecretEnv) {
		return fmt.Errorf("%s.token_secret_env is not a valid variable name", section)
	}
	if e.InsecureSkipVerify && (e.CAFile != "" || e.Fingerprint != "") {
		return fmt.Errorf("%s: insecure_skip_verify cannot be combined with ca_file or fingerprint", section)
	}
	if e.Fingerprint != "" {
		if _, err := apiclient.ParseFingerprint(e.Fingerprint); err != nil {
			return fmt.Errorf("%s.fingerprint: %w", section, err)
		}
	}
	if e.Timeout < 0 {
		return fmt.Errorf("%s.timeout must not be negative", section)
	}
	return nil
}

// ResolveSecret reads the token secret from TokenSecretFile if set, otherwise
// from the environment variable TokenSecretEnv (or defaultEnv). It returns
// warnings about unsafe file permissions separately so callers can print them.
func (e Endpoint) ResolveSecret(defaultEnv string, getenv func(string) string) (apiclient.Secret, []string, error) {
	var warnings []string
	if e.TokenSecretFile != "" {
		info, err := os.Stat(e.TokenSecretFile)
		if err != nil {
			return "", nil, fmt.Errorf("token secret file: %w", err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			warnings = append(warnings, fmt.Sprintf(
				"token secret file %s is accessible by group or others (mode %o); consider chmod 600",
				e.TokenSecretFile, info.Mode().Perm()))
		}
		data, err := os.ReadFile(e.TokenSecretFile)
		if err != nil {
			return "", nil, fmt.Errorf("token secret file: %w", err)
		}
		s := strings.TrimSpace(string(data))
		if s == "" {
			return "", nil, fmt.Errorf("token secret file %s is empty", e.TokenSecretFile)
		}
		return apiclient.Secret(s), warnings, nil
	}
	name := e.TokenSecretEnv
	if name == "" {
		name = defaultEnv
	}
	s := strings.TrimSpace(getenv(name))
	if s == "" {
		return "", nil, fmt.Errorf("token secret not found: set token_secret_file or the %s environment variable", name)
	}
	return apiclient.Secret(s), nil, nil
}
