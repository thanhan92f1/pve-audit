// Package pvetest provides an HTTPS test server that emulates the Proxmox VE
// and Proxmox Backup Server JSON APIs with canned responses. It asserts that
// every request is a GET carrying the expected Authorization header.
package pvetest

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type route struct {
	status int
	body   []byte
}

// Server is a fake API server. Register routes before issuing requests.
type Server struct {
	*httptest.Server

	t        testing.TB
	wantAuth string

	mu     sync.Mutex
	routes map[string]route
	hits   map[string]int
}

// New starts a TLS server that requires the Authorization header wantAuth.
// It is closed automatically when the test ends.
func New(t testing.TB, wantAuth string) *Server {
	t.Helper()
	s := &Server{t: t, wantAuth: wantAuth, routes: map[string]route{}, hits: map[string]int{}}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// key normalises a request target ("/api2/json/..." plus optional query).
func key(path, rawQuery string) string {
	if rawQuery == "" {
		return path
	}
	return path + "?" + rawQuery
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.t.Errorf("pvetest: unexpected %s %s (the auditor must be read-only)", r.Method, r.URL)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if got := r.Header.Get("Authorization"); got != s.wantAuth {
		s.t.Errorf("pvetest: %s: wrong Authorization header", r.URL.Path)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"data":null}`))
		return
	}
	k := key(r.URL.EscapedPath(), r.URL.RawQuery)
	s.mu.Lock()
	rt, ok := s.routes[k]
	s.hits[k]++
	s.mu.Unlock()
	if !ok {
		s.t.Errorf("pvetest: unexpected request %s", k)
		w.WriteHeader(http.StatusNotImplemented)
		_, _ = w.Write([]byte(`{"data":null}`))
		return
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.WriteHeader(rt.status)
	_, _ = w.Write(rt.body)
}

// Handle serves data (a JSON value) wrapped as {"data": ...} for target,
// which is the path below /api2/json with an optional "?query".
func (s *Server) Handle(target, data string) {
	path, query, _ := strings.Cut(target, "?")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes[key("/api2/json"+path, query)] = route{
		status: http.StatusOK,
		body:   []byte(`{"data":` + data + `}`),
	}
}

// HandleFile is like Handle but reads the JSON value from a file.
func (s *Server) HandleFile(target, file string) {
	s.t.Helper()
	b, err := os.ReadFile(filepath.Clean(file))
	if err != nil {
		s.t.Fatalf("pvetest: %v", err)
	}
	s.Handle(target, string(b))
}

// HandleRaw serves an arbitrary status and body for target.
func (s *Server) HandleRaw(target string, status int, body string) {
	path, query, _ := strings.Cut(target, "?")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.routes[key("/api2/json"+path, query)] = route{status: status, body: []byte(body)}
}

// Hits returns how often target was requested.
func (s *Server) Hits(target string) int {
	path, query, _ := strings.Cut(target, "?")
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[key("/api2/json"+path, query)]
}

// Fingerprint returns the SHA-256 fingerprint of the server certificate.
func (s *Server) Fingerprint() string {
	sum := sha256.Sum256(s.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// HandleManifest registers every route listed in a manifest file. Each
// non-empty line that does not start with "#" holds a target and a JSON
// file name, separated by whitespace; file names are relative to the
// manifest's directory.
func (s *Server) HandleManifest(manifest string) {
	s.t.Helper()
	data, err := os.ReadFile(filepath.Clean(manifest))
	if err != nil {
		s.t.Fatalf("pvetest: %v", err)
	}
	dir := filepath.Dir(manifest)
	for n, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			s.t.Fatalf("pvetest: %s:%d: want \"<target> <file>\"", manifest, n+1)
		}
		s.HandleFile(fields[0], filepath.Join(dir, fields[1]))
	}
}
