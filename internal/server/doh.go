package server

import (
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"strconv"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/miekg/dns"
)

func base64URLDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

const dohPath = "/dns-query"
const dohContentType = "application/dns-message"

// dohHandler wraps a DNS handler for HTTP POST/GET (RFC 8484).
type dohHandler struct {
	handler *Handler
}

func (d *dohHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != dohPath {
		http.NotFound(w, r)
		return
	}
	var body []byte
	var err error
	switch r.Method {
	case http.MethodPost:
		if r.Header.Get("Content-Type") != dohContentType {
			http.Error(w, "bad content-type", http.StatusUnsupportedMediaType)
			return
		}
		body, err = io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	case http.MethodGet:
		// Optional: GET with ?dns= base64url-encoded query
		q := r.URL.Query().Get("dns")
		if q == "" {
			http.Error(w, "missing dns parameter", http.StatusBadRequest)
			return
		}
		body, err = base64URLDecode(q)
		if err != nil {
			http.Error(w, "invalid dns parameter", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req := new(dns.Msg)
	if err := req.Unpack(body); err != nil {
		http.Error(w, "invalid dns message", http.StatusBadRequest)
		return
	}
	resp := d.handler.Handle(req)
	packed, err := resp.Pack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", dohContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(packed)
}

// ServeDoH starts an HTTP(S) server for DoH. It blocks until the server fails.
func ServeDoH(handler *Handler, port int, tlsCert, tlsKey string) error {
	if port <= 0 {
		port = 8443
	}
	addr := net.JoinHostPort("", strconv.Itoa(port))
	h := &dohHandler{handler: handler}
	server := &http.Server{
		Addr:    addr,
		Handler: h,
	}
	if tlsCert != "" && tlsKey != "" {
		logging.Infof("DoH server listening on port %d (TLS)", port)
		return server.ListenAndServeTLS(tlsCert, tlsKey)
	}
	logging.Infof("DoH server listening on port %d (plain)", port)
	return server.ListenAndServe()
}
