// Package pve contains typed, read-only accessors for the parts of the
// Proxmox VE REST API that pve-audit uses. Response shapes follow the public
// API viewer at https://pve.proxmox.com/pve-docs/api-viewer/.
package pve

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/thanhan92f1/pve-audit/internal/apiclient"
)

// Int is re-exported for convenience.
type Int = apiclient.Int

// Resource is one entry of GET /cluster/resources.
type Resource struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Node       string `json:"node"`
	Status     string `json:"status"`
	Name       string `json:"name"`
	VMID       Int    `json:"vmid"`
	Template   Int    `json:"template"`
	Tags       string `json:"tags"`
	Storage    string `json:"storage"`
	Content    string `json:"content"`
	PluginType string `json:"plugintype"`
	Shared     Int    `json:"shared"`
	Disk       Int    `json:"disk"`
	MaxDisk    Int    `json:"maxdisk"`
	HAState    string `json:"hastate"`
}

// IsGuest reports whether r is a VM or a container.
func (r Resource) IsGuest() bool { return r.Type == "qemu" || r.Type == "lxc" }

// IsTemplate reports whether r is a guest template.
func (r Resource) IsTemplate() bool { return r.Template != 0 }

// TagList splits the tag string. Proxmox uses ";" but older tooling wrote
// "," or spaces, so all three are accepted.
func (r Resource) TagList() []string {
	return strings.FieldsFunc(r.Tags, func(c rune) bool {
		return c == ';' || c == ',' || c == ' '
	})
}

// HasTag reports whether r carries tag (case-insensitive).
func (r Resource) HasTag(tag string) bool {
	for _, t := range r.TagList() {
		if strings.EqualFold(t, tag) {
			return true
		}
	}
	return false
}

// HasContent reports whether a storage resource allows content type c.
func (r Resource) HasContent(c string) bool {
	for _, part := range strings.Split(r.Content, ",") {
		if strings.TrimSpace(part) == c {
			return true
		}
	}
	return false
}

// Label is a short human readable identifier such as "qemu/100 (web01)".
func (r Resource) Label() string {
	switch {
	case r.IsGuest():
		s := r.Type + "/" + strconv.FormatInt(int64(r.VMID), 10)
		if r.Name != "" {
			s += " (" + r.Name + ")"
		}
		return s
	case r.Type == "storage":
		return "storage/" + r.Storage
	case r.Type == "node":
		return "node/" + r.Node
	}
	return r.ID
}

// Config is a guest configuration from .../qemu/{vmid}/config or
// .../lxc/{vmid}/config. All values are kept as strings: numbers are
// formatted without an exponent and booleans become "1" or "0".
type Config map[string]string

// UnmarshalJSON implements json.Unmarshaler.
func (c *Config) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	m := make(Config, len(raw))
	for k, v := range raw {
		switch x := v.(type) {
		case nil:
			continue
		case string:
			m[k] = x
		case json.Number:
			m[k] = x.String()
		case bool:
			if x {
				m[k] = "1"
			} else {
				m[k] = "0"
			}
		default:
			enc, err := json.Marshal(x)
			if err != nil {
				return fmt.Errorf("config key %s: %w", k, err)
			}
			m[k] = string(enc)
		}
	}
	*c = m
	return nil
}

// Snapshot is one entry of GET .../snapshot. The pseudo snapshot "current"
// marks the running state and has no snaptime.
type Snapshot struct {
	Name        string `json:"name"`
	SnapTime    Int    `json:"snaptime"`
	Description string `json:"description"`
	Parent      string `json:"parent"`
}

// Volume is one entry of GET /nodes/{node}/storage/{storage}/content.
type Volume struct {
	VolID   string `json:"volid"`
	VMID    Int    `json:"vmid"`
	CTime   Int    `json:"ctime"`
	Format  string `json:"format"`
	Size    Int    `json:"size"`
	Content string `json:"content"`
}

// HAResource is one entry of GET /cluster/ha/resources.
type HAResource struct {
	SID   string `json:"sid"`
	State string `json:"state"`
	Group string `json:"group"`
	Type  string `json:"type"`
}

// VMID extracts the numeric guest id from a service id such as "vm:100".
func (h HAResource) VMID() (int64, bool) {
	s := h.SID
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		s = s[i+1:]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// NotBackedUp is one entry of GET /cluster/backup-info/not-backed-up.
type NotBackedUp struct {
	VMID Int    `json:"vmid"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// Package is one entry of GET /nodes/{node}/apt/update.
type Package struct {
	Package    string `json:"Package"`
	Version    string `json:"Version"`
	OldVersion string `json:"OldVersion"`
	Origin     string `json:"Origin"`
	Priority   string `json:"Priority"`
}

// Repositories is the result of GET /nodes/{node}/apt/repositories.
type Repositories struct {
	Infos         []RepositoryInfo     `json:"infos"`
	StandardRepos []StandardRepository `json:"standard-repos"`
	Errors        []RepositoryError    `json:"errors"`
}

// RepositoryInfo is an informational message or warning about a repository.
type RepositoryInfo struct {
	Path     string `json:"path"`
	Index    Int    `json:"index"`
	Kind     string `json:"kind"`
	Message  string `json:"message"`
	Property string `json:"property"`
}

// StandardRepository describes one of the well-known Proxmox repositories.
// Status is nil when the repository is not configured at all, 1 when it is
// enabled and 0 when it is configured but disabled.
type StandardRepository struct {
	Handle string `json:"handle"`
	Name   string `json:"name"`
	Status *Int   `json:"status"`
}

// Enabled reports whether the repository is configured and enabled.
func (s StandardRepository) Enabled() bool { return s.Status != nil && *s.Status == 1 }

// RepositoryError reports a repository file that could not be parsed.
type RepositoryError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// Subscription is the result of GET /nodes/{node}/subscription.
type Subscription struct {
	Status      string `json:"status"`
	Level       string `json:"level"`
	ProductName string `json:"productname"`
	NextDueDate string `json:"nextduedate"`
	Message     string `json:"message"`
}

// Active reports whether the node has an active subscription.
func (s Subscription) Active() bool { return strings.EqualFold(s.Status, "active") }

// CertificateInfo is one entry of GET /nodes/{node}/certificates/info.
type CertificateInfo struct {
	Filename    string `json:"filename"`
	Subject     string `json:"subject"`
	Issuer      string `json:"issuer"`
	NotBefore   Int    `json:"notbefore"`
	NotAfter    Int    `json:"notafter"`
	Fingerprint string `json:"fingerprint"`
}
