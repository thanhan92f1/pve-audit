package apiclient_test

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thanhan92f1/pve-audit/internal/apiclient"
	"github.com/thanhan92f1/pve-audit/internal/pvetest"
)

const (
	tokenID = "audit@pve!ci"
	secret  = "s3cr3t"
	pveAuth = "PVEAPIToken=audit@pve!ci=s3cr3t"
)

func newClient(t *testing.T, url string, tlsOpts apiclient.TLSOptions) *apiclient.Client {
	t.Helper()
	c, err := apiclient.New(apiclient.Options{
		BaseURL:   url,
		Scheme:    "PVEAPIToken",
		TokenID:   tokenID,
		Separator: "=",
		Secret:    secret,
		TLS:       tlsOpts,
		Timeout:   5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return c
}

func TestGetSendsTokenAndDecodesData(t *testing.T) {
	srv := pvetest.New(t, pveAuth)
	srv.Handle("/version", `{"version":"8.3.0","release":"8.3"}`)
	c := newClient(t, srv.URL+"/", apiclient.TLSOptions{Fingerprint: srv.Fingerprint()})

	var v struct {
		Version string `json:"version"`
	}
	if err := c.Get(context.Background(), "/version", nil, &v); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if v.Version != "8.3.0" {
		t.Fatalf("version = %q", v.Version)
	}
	if srv.Hits("/version") != 1 {
		t.Fatalf("expected exactly one request")
	}
}

func TestPBSAuthorizationFormat(t *testing.T) {
	srv := pvetest.New(t, "PBSAPIToken=backup@pbs!ci:s3cr3t")
	srv.Handle("/ping", `{"pong":true}`)
	c, err := apiclient.New(apiclient.Options{
		BaseURL:   srv.URL,
		Scheme:    "PBSAPIToken",
		TokenID:   "backup@pbs!ci",
		Separator: ":",
		Secret:    secret,
		TLS:       apiclient.TLSOptions{Fingerprint: srv.Fingerprint()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Get(context.Background(), "/ping", nil, nil); err != nil {
		t.Fatalf("Get: %v", err)
	}
}

func TestStatusErrorHasDetailsButNoSecret(t *testing.T) {
	srv := pvetest.New(t, pveAuth)
	srv.HandleRaw("/cluster/resources", http.StatusForbidden,
		`{"data":null,"message":"Permission check failed (/, Sys.Audit)\n","errors":{"type":"value not allowed"}}`)
	c := newClient(t, srv.URL, apiclient.TLSOptions{Fingerprint: srv.Fingerprint()})

	err := c.Get(context.Background(), "/cluster/resources", nil, &[]any{})
	var se *apiclient.StatusError
	if !errors.As(err, &se) {
		t.Fatalf("want StatusError, got %T %v", err, err)
	}
	if se.Code != http.StatusForbidden {
		t.Fatalf("code = %d", se.Code)
	}
	msg := err.Error()
	for _, want := range []string{"403", "Permission check failed", "type: value not allowed"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not contain %q", msg, want)
		}
	}
	if strings.Contains(msg, secret) {
		t.Fatalf("error leaks the secret: %q", msg)
	}
}

func TestFingerprintMismatch(t *testing.T) {
	srv := pvetest.New(t, pveAuth)
	wrong := strings.Repeat("ab", 32)
	c := newClient(t, srv.URL, apiclient.TLSOptions{Fingerprint: wrong})
	err := c.Get(context.Background(), "/version", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("want fingerprint mismatch, got %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks the secret")
	}
	if srv.Hits("/version") != 0 {
		t.Fatalf("request must not reach the server")
	}
}

func writeCA(t *testing.T, srv *pvetest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCustomCA(t *testing.T) {
	srv := pvetest.New(t, pveAuth)
	srv.Handle("/version", `{}`)
	ca := writeCA(t, srv)

	if err := newClient(t, srv.URL, apiclient.TLSOptions{CAFile: ca}).Get(context.Background(), "/version", nil, nil); err != nil {
		t.Fatalf("CA only: %v", err)
	}
	both := apiclient.TLSOptions{CAFile: ca, Fingerprint: srv.Fingerprint()}
	if err := newClient(t, srv.URL, both).Get(context.Background(), "/version", nil, nil); err != nil {
		t.Fatalf("CA and fingerprint: %v", err)
	}
}

func TestSystemRootsRejectSelfSigned(t *testing.T) {
	srv := pvetest.New(t, pveAuth)
	err := newClient(t, srv.URL, apiclient.TLSOptions{}).Get(context.Background(), "/version", nil, nil)
	if err == nil {
		t.Fatal("expected a certificate verification error")
	}
	if srv.Hits("/version") != 0 {
		t.Fatalf("request must not reach the server")
	}
}

func TestInvalidCAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := apiclient.New(apiclient.Options{
		BaseURL: "https://pve.example.com:8006", Scheme: "PVEAPIToken", TokenID: tokenID,
		Separator: "=", Secret: secret, TLS: apiclient.TLSOptions{CAFile: path},
	})
	if err == nil || !strings.Contains(err.Error(), "no PEM certificates") {
		t.Fatalf("got %v", err)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var followed atomic.Bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Store(true) }))
	defer target.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer srv.Close()

	c := newClient(t, srv.URL, apiclient.TLSOptions{InsecureSkipVerify: true})
	err := c.Get(context.Background(), "/version", nil, nil)
	var se *apiclient.StatusError
	if !errors.As(err, &se) || se.Code != http.StatusFound {
		t.Fatalf("want 302 StatusError, got %v", err)
	}
	if followed.Load() {
		t.Fatal("redirect was followed")
	}
}

func TestMissingDataMember(t *testing.T) {
	srv := pvetest.New(t, pveAuth)
	srv.HandleRaw("/version", http.StatusOK, `{"success":1}`)
	c := newClient(t, srv.URL, apiclient.TLSOptions{Fingerprint: srv.Fingerprint()})
	if err := c.Get(context.Background(), "/version", nil, nil); err == nil {
		t.Fatal("expected error for missing data member")
	}
}

func TestQueryIsEncoded(t *testing.T) {
	srv := pvetest.New(t, pveAuth)
	srv.Handle("/nodes/pve1/storage/local/content?content=backup", `[]`)
	c := newClient(t, srv.URL, apiclient.TLSOptions{Fingerprint: srv.Fingerprint()})
	q := map[string][]string{"content": {"backup"}}
	if err := c.Get(context.Background(), "/nodes/pve1/storage/local/content", q, &[]any{}); err != nil {
		t.Fatal(err)
	}
}

func TestNewValidation(t *testing.T) {
	base := apiclient.Options{BaseURL: "https://pve.example.com:8006", Scheme: "PVEAPIToken",
		TokenID: tokenID, Separator: "=", Secret: secret}
	insecurePinned := apiclient.TLSOptions{InsecureSkipVerify: true, Fingerprint: strings.Repeat("00", 32)}
	cases := map[string]func(o *apiclient.Options){
		"empty url":        func(o *apiclient.Options) { o.BaseURL = "" },
		"ftp scheme":       func(o *apiclient.Options) { o.BaseURL = "ftp://pve.example.com" },
		"credentials":      func(o *apiclient.Options) { o.BaseURL = "https://u:p@pve.example.com" },
		"no secret":        func(o *apiclient.Options) { o.Secret = "" },
		"newline secret":   func(o *apiclient.Options) { o.Secret = "a\nb" },
		"insecure and pin": func(o *apiclient.Options) { o.TLS = insecurePinned },
		"bad fingerprint":  func(o *apiclient.Options) { o.TLS.Fingerprint = "abc" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			o := base
			mutate(&o)
			if _, err := apiclient.New(o); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	if _, err := apiclient.New(base); err != nil {
		t.Fatalf("valid options rejected: %v", err)
	}
}

func TestSecretIsRedacted(t *testing.T) {
	s := apiclient.Secret(secret)
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%v %s %#v", s, s, s), fmt.Sprintf("%+v", struct{ S apiclient.Secret }{s})} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret visible in %q", out)
		}
	}
	c, err := apiclient.New(apiclient.Options{BaseURL: "https://pve.example.com:8006", Scheme: "PVEAPIToken",
		TokenID: tokenID, Separator: "=", Secret: s})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fmt.Sprint(c), secret) {
		t.Fatal("client String leaks the secret")
	}
}

func TestParseFingerprint(t *testing.T) {
	hexStr := strings.Repeat("0a", 32)
	colon := strings.TrimSuffix(strings.Repeat("0A:", 32), ":")
	for _, in := range []string{hexStr, colon, "sha256:" + hexStr, "SHA256:" + colon, " " + hexStr + " "} {
		b, err := apiclient.ParseFingerprint(in)
		if err != nil || len(b) != 32 || b[0] != 0x0a {
			t.Errorf("ParseFingerprint(%q) = %x, %v", in, b, err)
		}
	}
	for _, in := range []string{"", "zz", strings.Repeat("0a", 31), strings.Repeat("0a", 33)} {
		if _, err := apiclient.ParseFingerprint(in); err == nil {
			t.Errorf("ParseFingerprint(%q) accepted", in)
		}
	}
	if got := apiclient.FormatFingerprint([]byte{0xab, 0x01}); got != "AB:01" {
		t.Errorf("FormatFingerprint = %q", got)
	}
}
