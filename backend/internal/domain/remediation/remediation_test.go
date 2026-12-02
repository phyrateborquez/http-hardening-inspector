package remediation

import (
	"strings"
	"testing"

	"http-hardening-inspector/backend/internal/domain"
)

func allHeaders() []string {
	return []string{
		"content-security-policy",
		"strict-transport-security",
		"permissions-policy",
		"x-frame-options",
		"x-content-type-options",
		"referrer-policy",
	}
}

func ausentes(headers []string) []domain.Finding {
	findings := make([]domain.Finding, 0, len(headers))
	for _, h := range headers {
		findings = append(findings, domain.Finding{Header: h, Present: false, Severity: domain.SeverityHigh, Max: 20})
	}
	return findings
}

func presentes(headers []string) []domain.Finding {
	findings := make([]domain.Finding, 0, len(headers))
	for _, h := range headers {
		findings = append(findings, domain.Finding{
			Header:   h,
			Present:  true,
			Value:    "valor",
			Severity: domain.SeverityInfo,
			Score:    20,
			Max:      20,
		})
	}
	return findings
}

func TestSinHallazgosDevuelveVacios(t *testing.T) {
	r := Generate([]domain.Finding{})
	if r.Cloudflare != "" {
		t.Fatalf("Cloudflare = %q, se esperaba vacio", r.Cloudflare)
	}
	if r.Htaccess != "" {
		t.Fatalf("Htaccess = %q, se esperaba vacio", r.Htaccess)
	}
	missing := Missing([]domain.Finding{})
	if missing == nil {
		t.Fatal("Missing devolvio nil, se esperaba slice vacio")
	}
	if len(missing) != 0 {
		t.Fatalf("Missing = %v, se esperaba vacio", missing)
	}
}

func TestTodasPresentesDevuelveVacios(t *testing.T) {
	findings := presentes(allHeaders())
	r := Generate(findings)
	if r.Cloudflare != "" || r.Htaccess != "" {
		t.Fatalf("se esperaba remediation vacia, se obtuvo %+v", r)
	}
	if got := Missing(findings); len(got) != 0 {
		t.Fatalf("Missing = %v, se esperaba vacio", got)
	}
}

func TestSoloCSPAusente(t *testing.T) {
	findings := append(ausentes([]string{"content-security-policy"}), presentes([]string{"x-frame-options"})...)
	r := Generate(findings)

	if !strings.Contains(r.Cloudflare, "Content-Security-Policy") {
		t.Fatalf("Cloudflare no menciona la cabecera: %q", r.Cloudflare)
	}
	if !strings.HasPrefix(r.Cloudflare, "# Cloudflare > Rules > Transform Rules > Modify Response Header") {
		t.Fatalf("Cloudflare no empieza con el comentario esperado: %q", r.Cloudflare)
	}
	if !strings.Contains(r.Cloudflare, "# Set static header: Content-Security-Policy = default-src 'self'") {
		t.Fatalf("Cloudflare no contiene la linea esperada: %q", r.Cloudflare)
	}
	if !strings.Contains(r.Htaccess, "<IfModule mod_headers.c>") || !strings.Contains(r.Htaccess, "</IfModule>") {
		t.Fatalf("Htaccess no contiene el bloque IfModule: %q", r.Htaccess)
	}
	if !strings.Contains(r.Htaccess, "Content-Security-Policy") {
		t.Fatalf("Htaccess no menciona la cabecera: %q", r.Htaccess)
	}
	if got := strings.Count(r.Cloudflare, "# Set static header:"); got != 1 {
		t.Fatalf("lineas Set static header = %d, se esperaba 1", got)
	}
	if got := strings.Count(r.Htaccess, "Header always set"); got != 1 {
		t.Fatalf("lineas Header always set = %d, se esperaba 1", got)
	}

	wantHtaccess := "<IfModule mod_headers.c>\n  Header always set Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests\"\n</IfModule>"
	if r.Htaccess != wantHtaccess {
		t.Fatalf("Htaccess =\n%q\nse esperaba\n%q", r.Htaccess, wantHtaccess)
	}

	wantCloudflare := "# Cloudflare > Rules > Transform Rules > Modify Response Header\n# Set static header: Content-Security-Policy = default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
	if r.Cloudflare != wantCloudflare {
		t.Fatalf("Cloudflare =\n%q\nse esperaba\n%q", r.Cloudflare, wantCloudflare)
	}
}

func TestTodasAusentes(t *testing.T) {
	findings := ausentes(allHeaders())
	r := Generate(findings)

	if got := strings.Count(r.Htaccess, "Header always set"); got != 6 {
		t.Fatalf("lineas Header always set = %d, se esperaba 6", got)
	}
	if got := strings.Count(r.Cloudflare, "# Set static header:"); got != 6 {
		t.Fatalf("lineas Set static header = %d, se esperaba 6", got)
	}
	if !strings.HasPrefix(r.Htaccess, "<IfModule mod_headers.c>\n") {
		t.Fatalf("Htaccess no empieza con el bloque IfModule: %q", r.Htaccess)
	}
	if !strings.HasSuffix(r.Htaccess, "</IfModule>") {
		t.Fatalf("Htaccess no termina con </IfModule>: %q", r.Htaccess)
	}
	if strings.HasSuffix(r.Htaccess, "\n") || strings.HasSuffix(r.Cloudflare, "\n") {
		t.Fatal("los snippets no deben terminar con salto de linea")
	}

	nombres := []string{
		"Content-Security-Policy",
		"Strict-Transport-Security",
		"Permissions-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
	}
	posicionPrevia := -1
	for _, nombre := range nombres {
		pos := strings.Index(r.Htaccess, "Header always set "+nombre+" ")
		if pos < 0 {
			t.Fatalf("Htaccess no contiene %q: %q", nombre, r.Htaccess)
		}
		if pos <= posicionPrevia {
			t.Fatalf("las cabeceras no respetan el orden de los findings: %q", r.Htaccess)
		}
		posicionPrevia = pos
	}
}

func TestMissingOrdenYMinusculas(t *testing.T) {
	findings := []domain.Finding{
		{Header: "X-Frame-Options", Present: false},
		{Header: "content-security-policy", Present: true},
		{Header: "Strict-Transport-Security", Present: false},
		{Header: "Referrer-Policy", Present: false},
	}
	got := Missing(findings)
	want := []string{"x-frame-options", "strict-transport-security", "referrer-policy"}
	if len(got) != len(want) {
		t.Fatalf("Missing = %v, se esperaba %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Missing = %v, se esperaba %v", got, want)
		}
	}
}

func TestGenerateDeterminista(t *testing.T) {
	findings := ausentes(allHeaders())
	primera := Generate(findings)
	segunda := Generate(findings)
	if primera != segunda {
		t.Fatalf("Generate no es determinista:\n%+v\n%+v", primera, segunda)
	}
	if primera.Cloudflare == "" || primera.Htaccess == "" {
		t.Fatalf("se esperaban snippets no vacios, se obtuvo %+v", primera)
	}
}

func TestSnippetsSonTextoPlano(t *testing.T) {
	r := Generate(ausentes(allHeaders()))
	for _, snippet := range []string{r.Cloudflare, r.Htaccess} {
		minusculas := strings.ToLower(snippet)
		for _, etiqueta := range []string{"<html", "<div", "<pre", "<code", "&lt;", "&gt;"} {
			if strings.Contains(minusculas, etiqueta) {
				t.Fatalf("el snippet contiene marcado %q: %q", etiqueta, snippet)
			}
		}
	}
}
