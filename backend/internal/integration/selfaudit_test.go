package integration_test

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"http-hardening-inspector/backend/internal/adapters/in/httpapi"
	"http-hardening-inspector/backend/internal/adapters/out/safefetch"
	"http-hardening-inspector/backend/internal/app"
	"http-hardening-inspector/backend/internal/domain"
)

func staticDir(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	files := map[string]string{
		"index.html":                  `<!DOCTYPE html><html><body><div id="app"></div></body></html>`,
		"static/js/index.abc123.js":   `console.log("ok")`,
		"static/css/index.abc123.css": `body{color:#000}`,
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

func TestSelfAuditScoresAOrBetter(t *testing.T) {
	static, err := httpapi.NewStatic(staticDir(t))
	if err != nil {
		t.Fatalf("NewStatic fallo: %v", err)
	}
	defer static.Close()

	root := http.NewServeMux()
	self := httptest.NewTLSServer(root)
	t.Cleanup(self.Close)

	pool := x509.NewCertPool()
	pool.AddCert(self.Certificate())

	fetcher := safefetch.New(safefetch.Options{PermitLoopback: true, RootCAs: pool})
	inspector := app.NewInspector(fetcher)

	root.Handle("/api/", httpapi.NewHandler(inspector))
	root.Handle("/", static)

	report, status := inspectWithClient(t, self.Client(), self, self.URL+"/")
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}

	if report.Score < 85 {
		t.Fatalf("score = %d, se esperaba al menos 85 para cumplir el criterio A", report.Score)
	}

	if report.Grade != domain.GradeA && report.Grade != domain.GradeAPlus {
		t.Fatalf("grade = %q con score %d, se esperaba A o A+", report.Grade, report.Score)
	}

	required := map[string]bool{
		"content-security-policy":   false,
		"strict-transport-security": false,
		"permissions-policy":        false,
		"x-frame-options":           false,
		"x-content-type-options":    false,
		"referrer-policy":           false,
	}

	for _, finding := range report.Findings {
		if _, ok := required[finding.Header]; ok {
			required[finding.Header] = finding.Present
		}
	}

	for header, present := range required {
		if !present {
			t.Errorf("el servicio no envia %s a si mismo", header)
		}
	}
}

func TestSelfAuditAPIEndpointScoresAOrBetter(t *testing.T) {
	root := http.NewServeMux()
	self := httptest.NewTLSServer(root)
	t.Cleanup(self.Close)

	pool := x509.NewCertPool()
	pool.AddCert(self.Certificate())

	fetcher := safefetch.New(safefetch.Options{PermitLoopback: true, RootCAs: pool})
	inspector := app.NewInspector(fetcher)

	root.Handle("/api/", httpapi.NewHandler(inspector))

	report, status := inspectWithClient(t, self.Client(), self, self.URL+"/api/inspect")
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}

	if report.Score < 85 {
		t.Fatalf("el endpoint de API obtuvo %d, se esperaba al menos 85", report.Score)
	}

	if report.Grade != domain.GradeA && report.Grade != domain.GradeAPlus {
		t.Fatalf("grade = %q, se esperaba A o A+", report.Grade)
	}
}
