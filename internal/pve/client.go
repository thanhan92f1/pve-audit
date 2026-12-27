package pve

import (
	"context"
	"fmt"
	"net/url"
	"strconv"

	"github.com/thanhan92f1/pve-audit/internal/apiclient"
)

// Client wraps an apiclient.Client with typed Proxmox VE calls.
type Client struct {
	api *apiclient.Client
}

// New returns a Client using api for transport.
func New(api *apiclient.Client) *Client { return &Client{api: api} }

func esc(s string) string { return url.PathEscape(s) }

func guestPath(node, kind string, vmid int64) (string, error) {
	if kind != "qemu" && kind != "lxc" {
		return "", fmt.Errorf("pve: unknown guest type %q", kind)
	}
	return "/nodes/" + esc(node) + "/" + kind + "/" + strconv.FormatInt(vmid, 10), nil
}

// Resources returns GET /cluster/resources (nodes, guests and storages).
func (c *Client) Resources(ctx context.Context) ([]Resource, error) {
	var out []Resource
	err := c.api.Get(ctx, "/cluster/resources", nil, &out)
	return out, err
}

// GuestConfig returns the current configuration of a VM ("qemu") or
// container ("lxc").
func (c *Client) GuestConfig(ctx context.Context, node, kind string, vmid int64) (Config, error) {
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return nil, err
	}
	var out Config
	err = c.api.Get(ctx, p+"/config", nil, &out)
	return out, err
}

// Snapshots lists the snapshots of a guest, including the "current" entry.
func (c *Client) Snapshots(ctx context.Context, node, kind string, vmid int64) ([]Snapshot, error) {
	p, err := guestPath(node, kind, vmid)
	if err != nil {
		return nil, err
	}
	var out []Snapshot
	err = c.api.Get(ctx, p+"/snapshot", nil, &out)
	return out, err
}

// StorageContent lists volumes of the given content type ("backup", ...).
func (c *Client) StorageContent(ctx context.Context, node, storage, content string) ([]Volume, error) {
	var q url.Values
	if content != "" {
		q = url.Values{"content": {content}}
	}
	var out []Volume
	err := c.api.Get(ctx, "/nodes/"+esc(node)+"/storage/"+esc(storage)+"/content", q, &out)
	return out, err
}

// HAResources returns GET /cluster/ha/resources.
func (c *Client) HAResources(ctx context.Context) ([]HAResource, error) {
	var out []HAResource
	err := c.api.Get(ctx, "/cluster/ha/resources", nil, &out)
	return out, err
}

// NotBackedUp returns guests that no backup job covers.
func (c *Client) NotBackedUp(ctx context.Context) ([]NotBackedUp, error) {
	var out []NotBackedUp
	err := c.api.Get(ctx, "/cluster/backup-info/not-backed-up", nil, &out)
	return out, err
}

// AptUpdates returns the packages with pending updates according to the
// node's last "apt update" run.
func (c *Client) AptUpdates(ctx context.Context, node string) ([]Package, error) {
	var out []Package
	err := c.api.Get(ctx, "/nodes/"+esc(node)+"/apt/update", nil, &out)
	return out, err
}

// AptRepositories returns the repository configuration and its warnings.
func (c *Client) AptRepositories(ctx context.Context, node string) (Repositories, error) {
	var out Repositories
	err := c.api.Get(ctx, "/nodes/"+esc(node)+"/apt/repositories", nil, &out)
	return out, err
}

// Subscription returns the subscription status of a node.
func (c *Client) Subscription(ctx context.Context, node string) (Subscription, error) {
	var out Subscription
	err := c.api.Get(ctx, "/nodes/"+esc(node)+"/subscription", nil, &out)
	return out, err
}

// Certificates returns information about the node's TLS certificates.
func (c *Client) Certificates(ctx context.Context, node string) ([]CertificateInfo, error) {
	var out []CertificateInfo
	err := c.api.Get(ctx, "/nodes/"+esc(node)+"/certificates/info", nil, &out)
	return out, err
}
