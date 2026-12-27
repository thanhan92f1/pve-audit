package checks

import "context"

type nodeStatusOptions struct {
	Severity Severity `yaml:"severity"`
}

func init() {
	Register(Define("node-status",
		"Cluster nodes that are not online",
		true,
		func() nodeStatusOptions { return nodeStatusOptions{Severity: Critical} },
		runNodeStatus))
}

func runNodeStatus(ctx context.Context, env *Env, o nodeStatusOptions) ([]Finding, error) {
	nodes, err := env.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, n := range nodes {
		if n.Status != "online" {
			status := n.Status
			if status == "" {
				status = "unknown"
			}
			out = append(out, newFinding(o.Severity, n.Node, n.Label(), "node is not online (status: %s); node checks skip it", status))
		}
	}
	return out, nil
}
