package server

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
)

const dirListHTML = `<!DOCTYPE html>
<html lang="en">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<title>Exfil Files</title>
	<style>
		* { box-sizing: border-box; }
		body { font-family: system-ui, sans-serif; background: #1a1a1e; color: #e4e4e7; margin: 0; padding: 1.5rem 2rem; min-height: 100vh; }
		h1 { font-size: 1.5rem; font-weight: 600; margin: 0 0 1rem; color: #fafafa; }
		ul { list-style: none; padding: 0; margin: 0; }
		li { margin: 0.25rem 0; }
		a { color: #a78bfa; text-decoration: none; }
		a:hover { text-decoration: underline; }
		.empty { color: #71717a; font-style: italic; }
	</style>
</head>
<body>
	<h1>Exfil Files</h1>
	<ul>%s</ul>
</body>
</html>
`

// ServeWeb starts an HTTPS server (HTTP/1.1 only) that serves outdir as a directory listing
// and allows downloading files. It blocks until the server fails.
func ServeWeb(port int, outdir, tlsCert, tlsKey string) error {
	if port <= 0 {
		return nil
	}
	addr := ":" + strconv.Itoa(port)
	fs := http.FileServer(http.Dir(outdir))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			fs.ServeHTTP(w, r)
			return
		}
		path := filepath.Clean(r.URL.Path)
		if path == "." || path == "/" {
			path = ""
		} else {
			path = strings.TrimPrefix(path, "/")
		}
		f, err := http.Dir(outdir).Open(r.URL.Path)
		if err != nil {
			fs.ServeHTTP(w, r)
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			fs.ServeHTTP(w, r)
			return
		}
		if !fi.IsDir() {
			fs.ServeHTTP(w, r)
			return
		}
		entries, err := f.Readdir(-1)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].IsDir() != entries[j].IsDir() {
				return entries[i].IsDir()
			}
			return entries[i].Name() < entries[j].Name()
		})
		var items strings.Builder
		if path != "" {
			parent := filepath.Dir(path)
			if parent == "." {
				parent = ""
			}
			items.WriteString("<li><a href=\"/")
			if parent != "" {
				items.WriteString(parent + "/")
			}
			items.WriteString("\">../</a></li>")
		}
		for _, e := range entries {
			name := e.Name()
			if name == "." || name == ".." {
				continue
			}
			items.WriteString("<li><a href=\"")
			segPath := path
			if segPath != "" {
				segPath += "/"
			}
			items.WriteString("/" + segPath + url.PathEscape(name))
			if e.IsDir() {
				items.WriteString("/")
			}
			items.WriteString("\">")
			items.WriteString(strings.ReplaceAll(name, "&", "&amp;"))
			if e.IsDir() {
				items.WriteString("/")
			}
			items.WriteString("</a></li>")
		}
		if path == "" && len(entries) == 0 {
			items.WriteString("<li class=\"empty\">No files yet</li>")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(strings.Replace(dirListHTML, "%s", items.String(), 1)))
	})
	srv := &http.Server{
		Addr:         addr,
		Handler:      handler,
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)), // HTTP/1.1 only
	}
	logging.Infof("Web server listening on port %d (HTTPS)", port)
	return srv.ListenAndServeTLS(tlsCert, tlsKey)
}
