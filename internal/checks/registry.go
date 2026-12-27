package checks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Runner executes a configured check.
type Runner func(ctx context.Context, env *Env) ([]Finding, error)

// Definition describes a check. Build one with Define.
type Definition struct {
	ID          string
	Description string
	// DefaultEnabled tells whether the check runs when the configuration
	// does not mention it.
	DefaultEnabled bool
	// RequiresPBS marks checks that need the pbs section.
	RequiresPBS bool

	configure func(node *yaml.Node) (enabled *bool, run Runner, err error)
}

// validator is implemented by option structs that can be invalid.
type validator interface{ Validate() error }

// Define builds a Definition for a check with options of type T. defaults
// returns the option values used when the configuration omits them; run is
// called with the decoded options.
func Define[T any](id, description string, enabled bool, defaults func() T,
	run func(ctx context.Context, env *Env, opts T) ([]Finding, error)) Definition {
	return Definition{
		ID:             id,
		Description:    description,
		DefaultEnabled: enabled,
		configure: func(node *yaml.Node) (*bool, Runner, error) {
			opts := defaults()
			en, err := decodeOptions(node, &opts)
			if err != nil {
				return nil, nil, err
			}
			if v, ok := any(opts).(validator); ok {
				if err := v.Validate(); err != nil {
					return nil, nil, err
				}
			}
			return en, func(ctx context.Context, env *Env) ([]Finding, error) {
				return run(ctx, env, opts)
			}, nil
		},
	}
}

// decodeOptions splits off the common "enabled" key and strictly decodes the
// remaining keys into out, rejecting unknown option names.
func decodeOptions(node *yaml.Node, out any) (*bool, error) {
	if node == nil || node.Kind == 0 {
		return nil, nil
	}
	if node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	if node.Kind == yaml.ScalarNode && node.Tag == "!!null" {
		return nil, nil
	}
	if node.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: options must be a mapping", node.Line)
	}
	var enabled *bool
	rest := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for i := 0; i+1 < len(node.Content); i += 2 {
		k, v := node.Content[i], node.Content[i+1]
		if k.Value == "enabled" {
			var b bool
			if err := v.Decode(&b); err != nil {
				return nil, fmt.Errorf("line %d: enabled must be true or false", v.Line)
			}
			enabled = &b
			continue
		}
		rest.Content = append(rest.Content, k, v)
	}
	if len(rest.Content) == 0 {
		return enabled, nil
	}
	buf, err := yaml.Marshal(rest)
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(buf))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return nil, cleanYAMLError(err)
	}
	return enabled, nil
}

// cleanYAMLError drops the line numbers of the re-encoded document (they do
// not match the user's file) and Go type names from yaml.v3 errors.
func cleanYAMLError(err error) error {
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return err
	}
	msgs := make([]string, 0, len(te.Errors))
	for _, m := range te.Errors {
		if _, after, ok := strings.Cut(m, ": "); ok && strings.HasPrefix(m, "line ") {
			m = after
		}
		if i := strings.Index(m, " in type "); i >= 0 {
			m = m[:i]
		}
		msgs = append(msgs, m)
	}
	return errors.New(strings.Join(msgs, "; "))
}

var registry = map[string]Definition{}

// Register adds d to the registry. It panics on duplicate or empty ids, which
// can only happen through a programming error.
func Register(d Definition) {
	if d.ID == "" || d.configure == nil {
		panic("checks: Register called with an incomplete Definition; use Define")
	}
	if _, dup := registry[d.ID]; dup {
		panic("checks: duplicate check id " + d.ID)
	}
	registry[d.ID] = d
}

// All returns every registered check sorted by id.
func All() []Definition {
	out := make([]Definition, 0, len(registry))
	for _, d := range registry {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Lookup returns the check with the given id.
func Lookup(id string) (Definition, bool) {
	d, ok := registry[id]
	return d, ok
}

// Configured is a check that is ready to run.
type Configured struct {
	Definition
	run Runner
}

// Settings controls Configure.
type Settings struct {
	// Options holds the per-check YAML mappings from the configuration file.
	Options map[string]yaml.Node
	// Only, when not empty, runs exactly these checks regardless of their
	// enabled setting.
	Only []string
	// PBSConfigured tells whether a pbs section exists.
	PBSConfigured bool
}

// Configure validates the options of every check (enabled or not) and returns
// the checks that should run, sorted by id.
func Configure(s Settings) ([]Configured, error) {
	for id := range s.Options {
		if _, ok := registry[id]; !ok {
			return nil, fmt.Errorf("checks.%s: unknown check (see 'pve-audit checks')", id)
		}
	}
	only := map[string]bool{}
	for _, id := range s.Only {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := registry[id]; !ok {
			return nil, fmt.Errorf("unknown check %q (see 'pve-audit checks')", id)
		}
		only[id] = true
	}

	var out []Configured
	for _, d := range All() {
		var node *yaml.Node
		if n, ok := s.Options[d.ID]; ok {
			node = &n
		}
		enabled, run, err := d.configure(node)
		if err != nil {
			return nil, fmt.Errorf("checks.%s: %w", d.ID, err)
		}
		active := d.DefaultEnabled
		if enabled != nil {
			active = *enabled
		}
		explicit := (enabled != nil && *enabled) || only[d.ID]
		if len(only) > 0 {
			active = only[d.ID]
		}
		if active && d.RequiresPBS && !s.PBSConfigured {
			if explicit {
				return nil, fmt.Errorf("checks.%s: requires the pbs section in the configuration", d.ID)
			}
			active = false
		}
		if active {
			out = append(out, Configured{Definition: d, run: run})
		}
	}
	return out, nil
}
