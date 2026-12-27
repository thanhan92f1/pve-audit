package checks

import (
	"context"
	"strconv"
	"sync"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/pbs"
	"github.com/thanhan92f1/pve-audit/internal/pve"
)

// Exclude filters guests and nodes out of every check.
type Exclude struct {
	VMIDs     map[int64]bool
	Tags      []string
	Nodes     map[string]bool
	Templates bool
}

// PBSTarget is the optional Proxmox Backup Server configuration.
type PBSTarget struct {
	Client     *pbs.Client
	Datastores []string
	Namespace  string
}

// Env gives checks access to the APIs. Results that several checks need
// (cluster resources, guest configs) are fetched once per run and cached.
type Env struct {
	PVE     *pve.Client
	PBS     *PBSTarget
	Exclude Exclude
	// Now returns the current time; tests replace it.
	Now func() time.Time

	mu        sync.Mutex
	resLoaded bool
	resources []pve.Resource
	resErr    error
	configs   map[string]pve.Config
}

func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e *Env) allResources(ctx context.Context) ([]pve.Resource, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.resLoaded {
		e.resources, e.resErr = e.PVE.Resources(ctx)
		e.resLoaded = e.resErr == nil
	}
	return e.resources, e.resErr
}

func (e *Env) nodeExcluded(node string) bool { return e.Exclude.Nodes[node] }

func (e *Env) guestExcluded(g pve.Resource) bool {
	if e.nodeExcluded(g.Node) || e.Exclude.VMIDs[int64(g.VMID)] {
		return true
	}
	if e.Exclude.Templates && g.IsTemplate() {
		return true
	}
	for _, t := range e.Exclude.Tags {
		if g.HasTag(t) {
			return true
		}
	}
	return false
}

// Guests returns all VMs and containers that are not excluded, in API order.
func (e *Env) Guests(ctx context.Context) ([]pve.Resource, error) {
	all, err := e.allResources(ctx)
	if err != nil {
		return nil, err
	}
	var out []pve.Resource
	for _, r := range all {
		if r.IsGuest() && !e.guestExcluded(r) {
			out = append(out, r)
		}
	}
	return out, nil
}

// Nodes returns all cluster nodes that are not excluded.
func (e *Env) Nodes(ctx context.Context) ([]pve.Resource, error) {
	return e.ofType(ctx, "node")
}

// Storages returns one resource per storage and node, for nodes that are
// not excluded. Shared storages therefore appear once per node.
func (e *Env) Storages(ctx context.Context) ([]pve.Resource, error) {
	return e.ofType(ctx, "storage")
}

func (e *Env) ofType(ctx context.Context, typ string) ([]pve.Resource, error) {
	all, err := e.allResources(ctx)
	if err != nil {
		return nil, err
	}
	var out []pve.Resource
	for _, r := range all {
		if r.Type == typ && !e.nodeExcluded(r.Node) {
			out = append(out, r)
		}
	}
	return out, nil
}

// GuestConfig returns the (cached) configuration of guest g.
func (e *Env) GuestConfig(ctx context.Context, g pve.Resource) (pve.Config, error) {
	key := g.Type + "/" + strconv.FormatInt(int64(g.VMID), 10)
	e.mu.Lock()
	if cfg, ok := e.configs[key]; ok {
		e.mu.Unlock()
		return cfg, nil
	}
	e.mu.Unlock()

	cfg, err := e.PVE.GuestConfig(ctx, g.Node, g.Type, int64(g.VMID))
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	if e.configs == nil {
		e.configs = map[string]pve.Config{}
	}
	e.configs[key] = cfg
	e.mu.Unlock()
	return cfg, nil
}

// OnlineNodes returns the nodes that are not excluded and report status
// "online". Node-level API calls to offline nodes would only time out.
func (e *Env) OnlineNodes(ctx context.Context) ([]pve.Resource, error) {
	nodes, err := e.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	var out []pve.Resource
	for _, n := range nodes {
		if n.Status == "online" {
			out = append(out, n)
		}
	}
	return out, nil
}
