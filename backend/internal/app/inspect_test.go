package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"http-hardening-inspector/backend/internal/domain"
)

type fakeFetcher struct {
	result FetchResult
	err    error
	calls  int
	last   string
}

func (f *fakeFetcher) Fetch(ctx context.Context, rawURL string) (FetchResult, error) {
	f.calls++
	f.last = rawURL
	return f.result, f.err
}

func secureHeaders() map[string][]string {
	return map[string][]string{
		"Content-Security-Policy": []string{
			"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
		},
		"Strict-Transport-Security": []string{"max-age=31536000; includeSubDomains; preload"},
		"Permissions-Policy":        []string{"camera=(), microphone=(), geolocation=()"},
		"X-Frame-Options":           []string{"DENY"},
		"X-Content-Type-Options":    []string{"nosniff"},
		"Referrer-Policy":           []string{"strict-origin-when-cross-origin"},
	}
}

func TestInspectPerfectScore(t *testing.T) {
	fetcher := &fakeFetcher{result: FetchResult{
		FinalURL: "https://example.com/",
		Headers:  secureHeaders(),
	}}

	report, err := NewInspector(fetcher).Inspect(context.Background(), "https://example.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if report.Score != 100 {
		t.Fatalf("Score = %d, se esperaba 100", report.Score)
	}

	if report.Grade != domain.GradeAPlus {
		t.Fatalf("Grade = %q, se esperaba %q", report.Grade, domain.GradeAPlus)
	}

	if len(report.Findings) != 6 {
		t.Fatalf("Findings = %d, se esperaban 6", len(report.Findings))
	}

	if report.Remediation.Cloudflare != "" || report.Remediation.Htaccess != "" {
		t.Fatal("un reporte perfecto no debe generar remediacion")
	}
}

func TestInspectPenalizesHSTSOnPlainHTTP(t *testing.T) {
	fetcher := &fakeFetcher{result: FetchResult{
		FinalURL: "http://example.com/",
		Headers:  secureHeaders(),
	}}

	report, err := NewInspector(fetcher).Inspect(context.Background(), "http://example.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if report.Score != 75 {
		t.Fatalf("Score = %d, se esperaba 75", report.Score)
	}

	if report.Grade != domain.GradeB {
		t.Fatalf("Grade = %q, se esperaba %q", report.Grade, domain.GradeB)
	}

	var hsts domain.Finding
	for _, finding := range report.Findings {
		if finding.Header == "strict-transport-security" {
			hsts = finding
			break
		}
	}

	if !hsts.Present {
		t.Fatal("HSTS debe seguir marcado como presente")
	}

	if hsts.Score != 0 {
		t.Fatalf("HSTS Score = %d, se esperaba 0 sobre HTTP", hsts.Score)
	}
}

func TestInspectWithoutHeaders(t *testing.T) {
	fetcher := &fakeFetcher{result: FetchResult{
		FinalURL: "http://example.com/",
		Headers:  map[string][]string{},
	}}

	report, err := NewInspector(fetcher).Inspect(context.Background(), "http://example.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if report.Score != 0 {
		t.Fatalf("Score = %d, se esperaba 0", report.Score)
	}

	if report.Grade != domain.GradeF {
		t.Fatalf("Grade = %q, se esperaba %q", report.Grade, domain.GradeF)
	}

	if len(report.Findings) != 6 {
		t.Fatalf("Findings = %d, se esperaban 6", len(report.Findings))
	}

	if !strings.Contains(report.Remediation.Htaccess, "<IfModule mod_headers.c>") {
		t.Fatalf("remediacion sin bloque IfModule: %q", report.Remediation.Htaccess)
	}

	if !strings.Contains(report.Remediation.Cloudflare, "Content-Security-Policy") {
		t.Fatalf("remediacion Cloudflare sin CSP: %q", report.Remediation.Cloudflare)
	}
}

func TestInspectPropagatesFetcherError(t *testing.T) {
	fetcher := &fakeFetcher{err: ErrTimeout}

	_, err := NewInspector(fetcher).Inspect(context.Background(), "https://example.com")
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("error = %v, se esperaba %v", err, ErrTimeout)
	}
}

func TestInspectRejectsInvalidURLBeforeFetching(t *testing.T) {
	tests := []string{
		"",
		"   ",
		"ftp://example.com",
		"file:///etc/passwd",
		"https://",
		"example.com",
	}

	for _, raw := range tests {
		t.Run(raw, func(t *testing.T) {
			fetcher := &fakeFetcher{}
			_, err := NewInspector(fetcher).Inspect(context.Background(), raw)
			if !errors.Is(err, ErrInvalidURL) {
				t.Fatalf("error = %v, se esperaba %v", err, ErrInvalidURL)
			}
			if fetcher.calls != 0 {
				t.Fatalf("se llamo al fetcher %d veces para una URL invalida", fetcher.calls)
			}
		})
	}
}

func TestInspectNormalizesRedirects(t *testing.T) {
	fetcher := &fakeFetcher{result: FetchResult{
		FinalURL:  "https://example.com/",
		Redirects: nil,
		Headers:   map[string][]string{},
	}}

	report, err := NewInspector(fetcher).Inspect(context.Background(), "https://example.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if report.Redirects == nil {
		t.Fatal("Redirects no debe ser nil para serializarse como lista vacia")
	}

	if len(report.Redirects) != 0 {
		t.Fatalf("Redirects = %v, se esperaba vacio", report.Redirects)
	}
}

func TestInspectKeepsRedirectChain(t *testing.T) {
	fetcher := &fakeFetcher{result: FetchResult{
		FinalURL:  "https://www.example.com/",
		Redirects: []string{"https://example.com/", "https://www.example.com/"},
		Headers:   map[string][]string{},
	}}

	report, err := NewInspector(fetcher).Inspect(context.Background(), "https://example.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if len(report.Redirects) != 2 {
		t.Fatalf("Redirects = %v, se esperaban 2", report.Redirects)
	}

	if report.FinalURL != "https://www.example.com/" {
		t.Fatalf("FinalURL = %q", report.FinalURL)
	}
}

func TestInspectTrimsInput(t *testing.T) {
	fetcher := &fakeFetcher{result: FetchResult{Headers: map[string][]string{}}}

	if _, err := NewInspector(fetcher).Inspect(context.Background(), "  https://example.com  "); err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if fetcher.last != "https://example.com" {
		t.Fatalf("el fetcher recibio %q, se esperaba la URL recortada", fetcher.last)
	}
}
