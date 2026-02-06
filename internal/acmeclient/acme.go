package acmeclient

import (
	"net"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"sync"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
)

const acmeChallengePath = "/.well-known/acme-challenge/"

// tokenSafe matches a single path segment for ACME HTTP-01 (alphanumeric, hyphen, underscore only).
var tokenSafe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// ChallengeResponder serves ACME HTTP-01 challenge responses from an in-memory map.
type ChallengeResponder struct {
	mu    sync.RWMutex
	chals map[string]string // token -> key authorization
}

// NewChallengeResponder returns a new challenge responder.
func NewChallengeResponder() *ChallengeResponder {
	return &ChallengeResponder{chals: make(map[string]string)}
}

// Set stores the response for the given token. Call before Accept(chal).
func (c *ChallengeResponder) Set(token, response string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.chals[token] = response
}

// ServeHTTP implements http.Handler. Serves only GET /.well-known/acme-challenge/<token>.
func (c *ChallengeResponder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Path must be exactly /.well-known/acme-challenge/<token> with token a single segment.
	if path.Clean(r.URL.Path) != r.URL.Path {
		http.NotFound(w, r)
		return
	}
	if len(r.URL.Path) <= len(acmeChallengePath) {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path[:len(acmeChallengePath)] != acmeChallengePath {
		http.NotFound(w, r)
		return
	}
	token := r.URL.Path[len(acmeChallengePath):]
	if !tokenSafe.MatchString(token) {
		http.NotFound(w, r)
		return
	}
	c.mu.RLock()
	response, ok := c.chals[token]
	c.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(response))
}

// StartHTTP01Server starts an HTTP server on port that serves the challenge responder.
// Returns the server and listener so the caller can close the listener when done. Port 0 uses 80.
func StartHTTP01Server(responder *ChallengeResponder, port int) (*http.Server, net.Listener, error) {
	if port <= 0 {
		port = 80
	}
	addr := ":" + strconv.Itoa(port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler: responder,
	}
	logging.Infof("ACME HTTP-01 server listening on port %d", port)
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, ln, nil
}
