package httpapi

import (
	"net/http"
	"os"
	"path"
	"strings"
)

const staticContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

const indexFile = "index.html"

type StaticHandler struct {
	root *os.Root
}

func NewStatic(dir string) (*StaticHandler, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}

	return &StaticHandler{root: root}, nil
}

func (h *StaticHandler) Close() error {
	return h.root.Close()
}

func (h *StaticHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	name := cleanStaticPath(r.URL.Path)
	if !h.serveFile(w, r, name) {
		h.serveFile(w, r, indexFile)
	}
}

func (h *StaticHandler) serveFile(w http.ResponseWriter, r *http.Request, name string) bool {
	file, err := h.root.Open(name)
	if err != nil {
		return false
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil || info.IsDir() {
		return false
	}

	setStaticSecurityHeaders(w.Header())
	w.Header().Set("Content-Type", contentTypeFor(name))
	w.Header().Set("Cache-Control", cacheControlFor(name))

	http.ServeContent(w, r, info.Name(), info.ModTime(), file)

	return true
}

func cleanStaticPath(requestPath string) string {
	cleaned := path.Clean("/" + strings.TrimPrefix(requestPath, "/"))
	cleaned = strings.TrimPrefix(cleaned, "/")

	if cleaned == "" || cleaned == "." {
		return indexFile
	}

	return cleaned
}

func contentTypeFor(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	default:
		return "application/octet-stream"
	}
}

func cacheControlFor(name string) string {
	if path.Ext(name) == ".html" {
		return "no-cache"
	}

	return "public, max-age=31536000, immutable"
}

func setStaticSecurityHeaders(header http.Header) {
	header.Set("Content-Security-Policy", staticContentSecurityPolicy)
	header.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	header.Set("Cross-Origin-Opener-Policy", "same-origin")
	header.Set("Cross-Origin-Resource-Policy", "same-origin")
}
