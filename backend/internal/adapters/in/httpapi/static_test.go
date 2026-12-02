package httpapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newStaticDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	files := map[string]string{
		"index.html":               `<!DOCTYPE html><html><body><div id="app"></div></body></html>`,
		"static/js/index.abc.js":   `console.log("ok")`,
		"static/css/index.abc.css": `body{color:black}`,
	}

	for name, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("no se pudo crear la carpeta: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("no se pudo escribir %s: %v", name, err)
		}
	}

	return dir
}

func TestStaticServesIndex(t *testing.T) {
	dir := newStaticDir(t)
	handler, err := NewStatic(dir)
	if err != nil {
		t.Fatalf("NewStatic fallo: %v", err)
	}
	defer handler.Close()

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", recorder.Code)
	}

	if !strings.Contains(recorder.Body.String(), `id="app"`) {
		t.Fatalf("cuerpo inesperado: %q", recorder.Body.String())
	}

	if got := recorder.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("Content-Type = %q", got)
	}
}

func TestStaticServesAssetsWithCache(t *testing.T) {
	dir := newStaticDir(t)
	handler, err := NewStatic(dir)
	if err != nil {
		t.Fatalf("NewStatic fallo: %v", err)
	}
	defer handler.Close()

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/static/js/index.abc.js", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", recorder.Code)
	}

	if !strings.Contains(recorder.Body.String(), "console.log") {
		t.Fatalf("cuerpo inesperado: %q", recorder.Body.String())
	}

	if got := recorder.Header().Get("Cache-Control"); !strings.Contains(got, "immutable") {
		t.Fatalf("Cache-Control = %q, se esperaba immutable", got)
	}

	if got := recorder.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/javascript") {
		t.Fatalf("Content-Type = %q", got)
	}
}

func TestStaticFallsBackToIndex(t *testing.T) {
	dir := newStaticDir(t)
	handler, err := NewStatic(dir)
	if err != nil {
		t.Fatalf("NewStatic fallo: %v", err)
	}
	defer handler.Close()

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/ruta/inexistente", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200 con fallback", recorder.Code)
	}

	if !strings.Contains(recorder.Body.String(), `id="app"`) {
		t.Fatalf("el fallback no devolvio el index: %q", recorder.Body.String())
	}
}

func TestStaticSetsSecurityHeaders(t *testing.T) {
	dir := newStaticDir(t)
	handler, err := NewStatic(dir)
	if err != nil {
		t.Fatalf("NewStatic fallo: %v", err)
	}
	defer handler.Close()

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/", nil))

	expected := map[string]string{
		"X-Content-Type-Options":     "nosniff",
		"X-Frame-Options":            "DENY",
		"Referrer-Policy":            "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin",
	}

	for name, want := range expected {
		if got := recorder.Header().Get(name); got != want {
			t.Errorf("%s = %q, se esperaba %q", name, got, want)
		}
	}

	csp := recorder.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("CSP = %q, debe permitir scripts propios", csp)
	}

	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Fatalf("CSP = %q, no debe contener unsafe-*", csp)
	}
}

func TestStaticRejectsPathTraversal(t *testing.T) {
	dir := newStaticDir(t)
	handler, err := NewStatic(dir)
	if err != nil {
		t.Fatalf("NewStatic fallo: %v", err)
	}
	defer handler.Close()

	for _, target := range []string{"/../go.mod", "/../../package.json", "/static/../../index.html"} {
		t.Run(target, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.URL.Path = target
			handler.ServeHTTP(recorder, request)

			body := recorder.Body.String()
			if strings.Contains(body, "module http-hardening") || strings.Contains(body, "private") {
				t.Fatalf("se sirvio un archivo fuera de la carpeta estatica: %q", body)
			}
		})
	}
}

func TestStaticRejectsNonGet(t *testing.T) {
	dir := newStaticDir(t)
	handler, err := NewStatic(dir)
	if err != nil {
		t.Fatalf("NewStatic fallo: %v", err)
	}
	defer handler.Close()

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/", nil))

	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, se esperaba 405", recorder.Code)
	}
}

func TestNewStaticMissingDir(t *testing.T) {
	_, err := NewStatic(filepath.Join(t.TempDir(), "no-existe"))
	if err == nil {
		t.Fatal("se esperaba error para una carpeta inexistente")
	}
}
