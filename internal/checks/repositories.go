package checks

import (
	"context"
	"fmt"
)

type repositoriesOptions struct {
	Severity Severity `yaml:"severity"`
	// IgnoreMessages lists regular expressions of repository warnings to
	// suppress, for example 'no-subscription' on a home lab.
	IgnoreMessages []string `yaml:"ignore_messages"`
}

func (o repositoriesOptions) Validate() error {
	_, err := compileAll("ignore_messages", o.IgnoreMessages)
	return err
}

func init() {
	Register(Define("repositories",
		"APT repository warnings (e.g. no-subscription or test repository) and enterprise repository without subscription",
		true,
		func() repositoriesOptions { return repositoriesOptions{Severity: Warning} },
		runRepositories))
}

func runRepositories(ctx context.Context, env *Env, o repositoriesOptions) ([]Finding, error) {
	ignore, err := compileAll("ignore_messages", o.IgnoreMessages)
	if err != nil {
		return nil, err
	}
	nodes, err := env.OnlineNodes(ctx)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, n := range nodes {
		repos, err := env.PVE.AptRepositories(ctx, n.Node)
		if err != nil {
			return nil, fmt.Errorf("node %s: %w", n.Node, err)
		}
		var msgs []string
		seen := map[string]bool{}
		add := func(m string) {
			if !seen[m] && !matchAny(ignore, m) {
				seen[m] = true
				msgs = append(msgs, m)
			}
		}
		for _, e := range repos.Errors {
			add(fmt.Sprintf("cannot parse %s: %s", e.Path, e.Error))
		}
		for _, info := range repos.Infos {
			if info.Kind == "warning" {
				add(fmt.Sprintf("%s (%s)", info.Message, info.Path))
			}
		}
		for _, r := range repos.StandardRepos {
			if r.Handle != "enterprise" || !r.Enabled() {
				continue
			}
			sub, err := env.PVE.Subscription(ctx, n.Node)
			if err != nil {
				return nil, fmt.Errorf("node %s: %w", n.Node, err)
			}
			if !sub.Active() {
				add(fmt.Sprintf("enterprise repository is enabled but the node has no active subscription (status: %s); apt update will fail", sub.Status))
			}
		}
		for _, m := range msgs {
			out = append(out, newFinding(o.Severity, n.Node, n.Label(), "%s", m))
		}
	}
	return out, nil
}
