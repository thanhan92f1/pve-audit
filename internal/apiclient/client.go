// Package apiclient is a small, read-only JSON client shared by the Proxmox VE
// and Proxmox Backup Server API wrappers. It only ever issues GET requests,
// never follows redirects (so the token cannot be forwarded elsewhere) and
// never includes the token in errors or string representations.
package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// maxBody caps how much of a response body is read (32 MiB).
const maxBody = 32 << 20

// DefaultTimeout is used when Options.Timeout is zero.
const DefaultTimeout = 30 * time.Second

// Secret holds a credential. Formatting it with fmt never reveals the value.
type Secret string

// String implements fmt.Stringer.
func (Secret) String() string { return "[redacted]" }

// GoString implements fmt.GoStringer.
func (Secret) GoString() string { return "[redacted]" }

// Options configures a Client.
type Options struct {
	// BaseURL is the scheme, host and port of the server, for example
	// https://pve.example.com:8006. A trailing slash is ignored.
	BaseURL string
	// Scheme is the Authorization scheme: "PVEAPIToken" or "PBSAPIToken".
	Scheme string
	// TokenID is the full token id, user@realm!tokenname.
	TokenID string
	// Separator sits between the token id and the secret: "=" for Proxmox VE,
	// ":" for Proxmox Backup Server.
	Separator string
	// Secret is the token secret (UUID).
	Secret Secret
	// TLS controls server certificate verification.
	TLS TLSOptions
	// Timeout bounds each request. Zero means DefaultTimeout.
	Timeout time.Duration
	// UserAgent is sent with every request.
	UserAgent string
}

// Client issues authenticated GET requests against /api2/json.
type Client struct {
	base string
	auth string
	ua   string
	http *http.Client
}

// New validates opts and returns a Client.
func New(opts Options) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if base == "" {
		return nil, errors.New("apiclient: base URL is required")
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, fmt.Errorf("apiclient: invalid base URL: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("apiclient: base URL must use https:// (got %q)", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("apiclient: base URL has no host")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("apiclient: base URL must not contain credentials, a query or a fragment")
	}
	if opts.Scheme == "" || opts.Separator == "" {
		return nil, errors.New("apiclient: authorization scheme and separator are required")
	}
	if opts.TokenID == "" || opts.Secret == "" {
		return nil, errors.New("apiclient: token id and secret are required")
	}
	if strings.ContainsAny(opts.TokenID+string(opts.Secret), "\r\n\t ") {
		return nil, errors.New("apiclient: token id and secret must not contain whitespace")
	}
	tlsCfg, err := opts.TLS.config(u.Hostname())
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	ua := opts.UserAgent
	if ua == "" {
		ua = "pve-audit"
	}
	return &Client{
		base: base,
		auth: opts.Scheme + "=" + opts.TokenID + opts.Separator + string(opts.Secret),
		ua:   ua,
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// String describes the client without revealing credentials.
func (c *Client) String() string { return "apiclient(" + c.base + ")" }

// StatusError is returned for any non-200 response.
type StatusError struct {
	Path    string
	Code    int
	Status  string
	Details string
}

func (e *StatusError) Error() string {
	msg := fmt.Sprintf("GET %s: %s", e.Path, e.Status)
	if e.Details != "" {
		msg += " (" + e.Details + ")"
	}
	return msg
}

// Get fetches path (relative to /api2/json, starting with "/") with an
// optional query and decodes the "data" member of the response into out.
// Path segments that come from user or API data must already be escaped with
// url.PathEscape.
func (c *Client) Get(ctx context.Context, path string, query url.Values, out any) error {
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("apiclient: path %q must start with /", path)
	}
	target := c.base + "/api2/json" + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	req.Header.Set("Authorization", c.auth)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.ua)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("GET %s: reading response: %w", path, err)
	}
	if len(body) > maxBody {
		return fmt.Errorf("GET %s: response larger than %d bytes", path, maxBody)
	}
	if resp.StatusCode != http.StatusOK {
		return &StatusError{
			Path:    path,
			Code:    resp.StatusCode,
			Status:  resp.Status,
			Details: errorDetails(body),
		}
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("GET %s: invalid JSON response: %w", path, err)
	}
	if envelope.Data == nil {
		return fmt.Errorf("GET %s: response has no data member", path)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return fmt.Errorf("GET %s: decoding data: %w", path, err)
	}
	return nil
}

// errorDetails extracts the "message" and "errors" members that Proxmox
// servers put into error bodies, if any.
func errorDetails(body []byte) string {
	var e struct {
		Message string            `json:"message"`
		Errors  map[string]string `json:"errors"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	parts := []string{}
	if m := strings.TrimSpace(e.Message); m != "" {
		parts = append(parts, m)
	}
	keys := make([]string, 0, len(e.Errors))
	for k := range e.Errors {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+": "+strings.TrimSpace(e.Errors[k]))
	}
	s := strings.Join(parts, "; ")
	if len(s) > 512 {
		s = s[:512] + "..."
	}
	return s
}
