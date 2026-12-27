// Package pbs contains typed, read-only accessors for the parts of the
// Proxmox Backup Server API that pve-audit uses. Response shapes follow the
// public API viewer at https://pbs.proxmox.com/docs/api-viewer/.
package pbs

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/apiclient"
)

// Group is one entry of GET /admin/datastore/{store}/groups.
type Group struct {
	Type        string        `json:"backup-type"`
	ID          string        `json:"backup-id"`
	LastBackup  apiclient.Int `json:"last-backup"`
	BackupCount apiclient.Int `json:"backup-count"`
	Owner       string        `json:"owner"`
}

// Snapshot is one entry of GET /admin/datastore/{store}/snapshots.
type Snapshot struct {
	Type         string        `json:"backup-type"`
	ID           string        `json:"backup-id"`
	Time         apiclient.Int `json:"backup-time"`
	Size         apiclient.Int `json:"size"`
	Protected    bool          `json:"protected"`
	Verification *Verification `json:"verification"`
}

// Verification is the result of the last verify task of a snapshot.
type Verification struct {
	State string `json:"state"`
	UPID  string `json:"upid"`
}

// StartTime returns the start time of the verify task, decoded from its
// UPID ("UPID:node:pid:pstart:task_id:starttime:type:id:auth:" with
// hexadecimal numbers).
func (v Verification) StartTime() (time.Time, bool) {
	parts := strings.Split(v.UPID, ":")
	if len(parts) < 9 || parts[0] != "UPID" {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(parts[5], 16, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

// Client wraps an apiclient.Client with typed Proxmox Backup Server calls.
type Client struct {
	api *apiclient.Client
}

// New returns a Client using api for transport.
func New(api *apiclient.Client) *Client { return &Client{api: api} }

func nsQuery(ns string) url.Values {
	if ns == "" {
		return nil
	}
	return url.Values{"ns": {ns}}
}

// Groups lists the backup groups of a datastore (optionally a namespace).
func (c *Client) Groups(ctx context.Context, store, ns string) ([]Group, error) {
	var out []Group
	err := c.api.Get(ctx, "/admin/datastore/"+url.PathEscape(store)+"/groups", nsQuery(ns), &out)
	return out, err
}

// Snapshots lists all backup snapshots of a datastore (optionally a namespace).
func (c *Client) Snapshots(ctx context.Context, store, ns string) ([]Snapshot, error) {
	var out []Snapshot
	err := c.api.Get(ctx, "/admin/datastore/"+url.PathEscape(store)+"/snapshots", nsQuery(ns), &out)
	return out, err
}
