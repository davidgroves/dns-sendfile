package server

import (
	"crypto/tls"
	"net/http"
	"strconv"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
)

// ServeWeb starts an HTTPS server (HTTP/1.1 only) that serves outdir as a directory listing
// and allows downloading files. It blocks until the server fails.
func ServeWeb(port int, outdir, tlsCert, tlsKey string) error {
	if port <= 0 {
		return nil
	}
	addr := ":" + strconv.Itoa(port)
	handler := http.FileServer(http.Dir(outdir))
	srv := &http.Server{
		Addr:         addr,
		Handler:      handler,
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)), // HTTP/1.1 only
	}
	logging.Infof("Web server listening on port %d (HTTPS)", port)
	return srv.ListenAndServeTLS(tlsCert, tlsKey)
}
