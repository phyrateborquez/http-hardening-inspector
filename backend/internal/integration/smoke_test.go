package integration_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"http-hardening-inspector/backend/internal/adapters/in/httpapi"
	"http-hardening-inspector/backend/internal/adapters/out/safefetch"
	"http-hardening-inspector/backend/internal/app"
)

func TestSmokeRealInternet(t *testing.T) {
	if os.Getenv("HH_SMOKE") != "1" {
		t.Skip("humo opcional: HH_SMOKE=1 go test ./internal/integration -run TestSmoke -v")
	}

	target := os.Getenv("HH_SMOKE_URL")
	if target == "" {
		target = "https://github.com"
	}

	fetcher := safefetch.New(safefetch.Options{Timeout: 8 * time.Second})
	inspector := app.NewInspector(fetcher)

	api := httptest.NewServer(httpapi.NewHandler(inspector))
	t.Cleanup(api.Close)

	report, status := inspect(t, api, target)
	if status != http.StatusOK {
		t.Fatalf("status = %d para %s, se esperaba 200", status, target)
	}

	if report.FinalURL == "" {
		t.Fatal("FinalURL vacia")
	}

	if _, err := url.Parse(report.FinalURL); err != nil {
		t.Fatalf("FinalURL no parseable: %v", err)
	}

	if strings.HasPrefix(target, "https://") && !strings.HasPrefix(report.FinalURL, "https://") {
		t.Fatalf("FinalURL = %q, se esperaba HTTPS para un destino HTTPS", report.FinalURL)
	}

	if len(report.Findings) != 6 {
		t.Fatalf("Findings = %d, se esperaban 6", len(report.Findings))
	}

	t.Logf("score=%d grade=%s finalURL=%s", report.Score, report.Grade, report.FinalURL)
	for _, finding := range report.Findings {
		t.Logf("%s present=%v score=%d/%d", finding.Header, finding.Present, finding.Score, finding.Max)
	}

	_, blockedStatus := inspect(t, api, "http://10.0.0.5/")
	if blockedStatus != http.StatusUnprocessableEntity {
		t.Fatalf("destino interno: status = %d, se esperaba 422", blockedStatus)
	}
}
