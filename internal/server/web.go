package server

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// The dashboard is plain HTML, CSS and JavaScript embedded in the binary.
// There is no Node.js build step and no external asset at runtime.

//go:embed web/index.html web/styles.css web/app.js web/favicon.svg
var webFiles embed.FS

func (s *Server) staticHandler() http.Handler {
	sub, err := fs.Sub(webFiles, "web")
	if err != nil {
		// The embed directive above guarantees this cannot fail.
		panic(err)
	}
	files := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "not_found", "API endpoint not found")
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		p := path.Clean(r.URL.Path)
		switch p {
		case "/":
			serveEmbedded(w, r, "index.html", "text/html; charset=utf-8")
		case "/assets/styles.css":
			serveEmbedded(w, r, "styles.css", "text/css; charset=utf-8")
		case "/assets/app.js":
			serveEmbedded(w, r, "app.js", "text/javascript; charset=utf-8")
		case "/favicon.svg":
			serveEmbedded(w, r, "favicon.svg", "image/svg+xml")
		default:
			// Hash routing is used, so unknown paths are real 404s.
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				http.NotFound(w, r)
				return
			}
			// Serve a small in-memory 404 page rather than leaking files.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Not found · SkillGuard</title><body><h1>404</h1><p>Page not found. <a href=\"/\">Open the dashboard</a>.</p></body></html>"))
		}
		_ = files
	})
}

func serveEmbedded(w http.ResponseWriter, r *http.Request, name, contentType string) {
	data, err := webFiles.ReadFile("web/" + name)
	if err != nil {
		http.Error(w, "asset unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Last-Modified", time.Unix(0, 0).UTC().Format(http.TimeFormat))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(data)
}
