package integration_test

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"http-hardening-inspector/backend/internal/adapters/in/httpapi"
	"http-hardening-inspector/backend/internal/adapters/out/safefetch"
	"http-hardening-inspector/backend/internal/app"
	"http-hardening-inspector/backend/internal/domain"
)

func secureSite() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.WriteHeader(http.StatusOK)
	})
}

func weakSite() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	})
}

func newAPI(t *testing.T, permitLoopback bool, headers http.Handler) (*httptest.Server, *httptest.Server) {
	t.Helper()

	target := httptest.NewTLSServer(headers)
	t.Cleanup(target.Close)

	pool := x509.NewCertPool()
	pool.AddCert(target.Certificate())

	fetcher := safefetch.New(safefetch.Options{PermitLoopback: permitLoopback, RootCAs: pool})
	inspector := app.NewInspector(fetcher)
	api := httptest.NewServer(httpapi.NewHandler(inspector))
	t.Cleanup(api.Close)

	return api, target
}

func inspect(t *testing.T, api *httptest.Server, targetURL string) (domain.Report, int) {
	t.Helper()
	return inspectWithClient(t, http.DefaultClient, api, targetURL)
}

func inspectWithClient(t *testing.T, client *http.Client, api *httptest.Server, targetURL string) (domain.Report, int) {
	t.Helper()

	payload, err := json.Marshal(map[string]string{"url": targetURL})
	if err != nil {
		t.Fatalf("no se pudo serializar la peticion: %v", err)
	}

	response, err := client.Post(api.URL+"/api/inspect", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("peticion HTTP fallo: %v", err)
	}
	defer response.Body.Close()

	var report domain.Report
	if response.StatusCode == http.StatusOK {
		if err := json.NewDecoder(response.Body).Decode(&report); err != nil {
			t.Fatalf("respuesta no decodificable: %v", err)
		}
	}

	return report, response.StatusCode
}

func TestEndToEndSecureSiteScoresAPlus(t *testing.T) {
	api, target := newAPI(t, true, secureSite())

	report, status := inspect(t, api, target.URL)
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}

	if report.Score != 100 {
		t.Fatalf("Score = %d, se esperaba 100; findings = %+v", report.Score, report.Findings)
	}

	if report.Grade != domain.GradeAPlus {
		t.Fatalf("Grade = %q, se esperaba A+", report.Grade)
	}

	if len(report.Findings) != 6 {
		t.Fatalf("Findings = %d, se esperaban 6", len(report.Findings))
	}

	if report.Remediation.Cloudflare != "" || report.Remediation.Htaccess != "" {
		t.Fatalf("un sitio perfecto no debe generar remediacion")
	}
}

func TestEndToEndWeakSiteScoresF(t *testing.T) {
	api, target := newAPI(t, true, weakSite())

	report, status := inspect(t, api, target.URL)
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}

	if report.Grade != domain.GradeF {
		t.Fatalf("Grade = %q, se esperaba F con score %d", report.Grade, report.Score)
	}

	if report.Remediation.Cloudflare == "" || report.Remediation.Htaccess == "" {
		t.Fatal("un sitio debil debe traer remediacion en ambos formatos")
	}

	if !bytes.Contains([]byte(report.Remediation.Htaccess), []byte("<IfModule mod_headers.c>")) {
		t.Fatalf("snippet htaccess inesperado: %q", report.Remediation.Htaccess)
	}
}

func TestEndToEndBlockedTargetReturns422(t *testing.T) {
	api, _ := newAPI(t, false, secureSite())

	report, status := inspect(t, api, "http://10.0.0.5/")
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, se esperaba 422", status)
	}

	if report.Score != 0 || report.Grade != "" {
		t.Fatalf("un destino bloqueado no debe devolver informe: %+v", report)
	}
}

func TestEndToEndInvalidURLReturns400(t *testing.T) {
	api, _ := newAPI(t, false, secureSite())

	_, status := inspect(t, api, "file:///etc/passwd")
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", status)
	}
}

func TestEndToEndRedirectIsAudited(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		secureSite().ServeHTTP(w, r)
	}))
	t.Cleanup(target.Close)

	fetcher := safefetch.New(safefetch.Options{PermitLoopback: true})
	api := httptest.NewServer(httpapi.NewHandler(app.NewInspector(fetcher)))
	t.Cleanup(api.Close)

	report, status := inspect(t, api, target.URL+"/")
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}

	if len(report.Redirects) != 1 {
		t.Fatalf("Redirects = %v, se esperaba un salto", report.Redirects)
	}

	if report.FinalURL != target.URL+"/final" {
		t.Fatalf("FinalURL = %q, se esperaba %q", report.FinalURL, target.URL+"/final")
	}
}

func TestEndToEndHeaderValuesNeverContainHTML(t *testing.T) {
	api, target := newAPI(t, true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src https://evil.example/<script>alert(1)</script>")
		w.WriteHeader(http.StatusOK)
	}))

	report, status := inspect(t, api, target.URL)
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}

	var found bool
	for _, finding := range report.Findings {
		if finding.Header == "content-security-policy" {
			found = true
			if finding.Value == "" {
				t.Fatal("el valor auditado debe conservarse como texto")
			}
		}
	}

	if !found {
		t.Fatal("no se encontro el finding de CSP")
	}
}
