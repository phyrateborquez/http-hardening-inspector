package headers

import (
	"testing"

	"http-hardening-inspector/backend/internal/domain"
)

func TestAllWeightsAndOrder(t *testing.T) {
	wantIDs := []string{
		"content-security-policy",
		"strict-transport-security",
		"permissions-policy",
		"x-frame-options",
		"x-content-type-options",
		"referrer-policy",
	}
	wantWeights := []int{30, 25, 15, 10, 10, 10}

	evaluators := All()
	if len(evaluators) != len(wantIDs) {
		t.Fatalf("All() devolvio %d evaluadores, se esperaban %d", len(evaluators), len(wantIDs))
	}

	total := 0
	for i, evaluator := range evaluators {
		if evaluator.ID() != wantIDs[i] {
			t.Errorf("posicion %d: ID() = %q, se esperaba %q", i, evaluator.ID(), wantIDs[i])
		}
		if evaluator.MaxScore() != wantWeights[i] {
			t.Errorf("%s: MaxScore() = %d, se esperaba %d", wantIDs[i], evaluator.MaxScore(), wantWeights[i])
		}
		total += evaluator.MaxScore()
	}

	if total != 100 {
		t.Errorf("la suma de pesos es %d, se esperaba 100", total)
	}
}

func TestEvaluateAllEmptyMap(t *testing.T) {
	findings := EvaluateAll(map[string][]string{}, Context{})
	evaluators := All()

	if len(findings) != 6 {
		t.Fatalf("EvaluateAll devolvio %d findings, se esperaban 6", len(findings))
	}

	for i, finding := range findings {
		if finding.Header != evaluators[i].ID() {
			t.Errorf("posicion %d: Header = %q, se esperaba %q", i, finding.Header, evaluators[i].ID())
		}
		if finding.Score != 0 {
			t.Errorf("%s: Score = %d, se esperaba 0", finding.Header, finding.Score)
		}
		if finding.Max != evaluators[i].MaxScore() {
			t.Errorf("%s: Max = %d, se esperaba %d", finding.Header, finding.Max, evaluators[i].MaxScore())
		}
		if finding.Present {
			t.Errorf("%s: Present = true, se esperaba false", finding.Header)
		}
		if finding.Issues == nil {
			t.Errorf("%s: Issues es nil", finding.Header)
		}
		if len(finding.Issues) == 0 {
			t.Errorf("%s: Issues vacio, se esperaba al menos un issue", finding.Header)
		}
		if finding.Recommendation == "" {
			t.Errorf("%s: Recommendation vacia", finding.Header)
		}
	}
}

func TestEvaluateAllNilMap(t *testing.T) {
	findings := EvaluateAll(nil, Context{})
	if len(findings) != 6 {
		t.Fatalf("EvaluateAll(nil) devolvio %d findings, se esperaban 6", len(findings))
	}
	for _, finding := range findings {
		if finding.Score != 0 || finding.Present || finding.Issues == nil {
			t.Errorf("%s: se esperaba finding ausente con score 0 e issues no nil", finding.Header)
		}
	}
}

func TestEvaluateAllWithLowercaseKeys(t *testing.T) {
	headers := map[string][]string{
		"content-security-policy":   {"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"},
		"strict-transport-security": {"max-age=31536000; includeSubDomains; preload"},
		"permissions-policy":        {"camera=(), microphone=(), geolocation=()"},
		"x-frame-options":           {"DENY"},
		"x-content-type-options":    {"nosniff"},
		"referrer-policy":           {"strict-origin-when-cross-origin"},
	}

	findings := EvaluateAll(headers, Context{Scheme: "https"})
	if len(findings) != 6 {
		t.Fatalf("EvaluateAll devolvio %d findings, se esperaban 6", len(findings))
	}

	total := 0
	for _, finding := range findings {
		if !finding.Present {
			t.Errorf("%s: Present = false, se esperaba true", finding.Header)
		}
		if finding.Score != finding.Max {
			t.Errorf("%s: Score = %d, se esperaba %d", finding.Header, finding.Score, finding.Max)
		}
		if finding.Severity != domain.SeverityInfo {
			t.Errorf("%s: Severity = %q, se esperaba %q", finding.Header, finding.Severity, domain.SeverityInfo)
		}
		if len(finding.Issues) != 0 {
			t.Errorf("%s: Issues = %v, se esperaba vacio", finding.Header, finding.Issues)
		}
		total += finding.Score
	}

	if total != 100 {
		t.Errorf("score total = %d, se esperaba 100", total)
	}
}

func TestEvaluateAllWithCanonicalHTTPKeys(t *testing.T) {
	headers := map[string][]string{
		"Content-Security-Policy":   {"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'"},
		"Strict-Transport-Security": {"max-age=31536000; includeSubDomains; preload"},
		"Permissions-Policy":        {"camera=(), microphone=(), geolocation=()"},
		"X-Frame-Options":           {"DENY"},
		"X-Content-Type-Options":    {"nosniff"},
		"Referrer-Policy":           {"strict-origin-when-cross-origin"},
	}

	findings := EvaluateAll(headers, Context{Scheme: "https"})
	if len(findings) != 6 {
		t.Fatalf("EvaluateAll devolvio %d findings, se esperaban 6", len(findings))
	}

	total := 0
	for _, finding := range findings {
		if !finding.Present {
			t.Errorf("%s: Present = false, se esperaba true con claves canonica", finding.Header)
		}
		if finding.Score != finding.Max {
			t.Errorf("%s: Score = %d, se esperaba %d", finding.Header, finding.Score, finding.Max)
		}
		total += finding.Score
	}

	if total != 100 {
		t.Fatalf("score total = %d, se esperaba 100 con claves en formato canonico", total)
	}
}

func TestEvaluateAllHSTSSchemePolicy(t *testing.T) {
	headers := map[string][]string{
		"Strict-Transport-Security": {"max-age=31536000; includeSubDomains; preload"},
	}

	tests := []struct {
		name          string
		scheme        string
		wantScore     int
		wantSeverity  domain.Severity
		wantPlainHTTP bool
	}{
		{name: "http penaliza", scheme: "http", wantScore: 0, wantSeverity: domain.SeverityHigh, wantPlainHTTP: true},
		{name: "http en mayusculas penaliza", scheme: "HTTP", wantScore: 0, wantSeverity: domain.SeverityHigh, wantPlainHTTP: true},
		{name: "https conserva la puntuacion", scheme: "https", wantScore: 25, wantSeverity: domain.SeverityInfo},
		{name: "esquema desconocido no penaliza", scheme: "", wantScore: 25, wantSeverity: domain.SeverityInfo},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := EvaluateAll(headers, Context{Scheme: tc.scheme})

			var hsts domain.Finding
			var found bool
			for _, finding := range findings {
				if finding.Header == "strict-transport-security" {
					hsts = finding
					found = true
					break
				}
			}

			if !found {
				t.Fatal("no se encontro el finding de HSTS")
			}

			if !hsts.Present {
				t.Error("Present = false, se esperaba true")
			}
			if hsts.Max != 25 {
				t.Errorf("Max = %d, se esperaba 25", hsts.Max)
			}
			if hsts.Score != tc.wantScore {
				t.Errorf("Score = %d, se esperaba %d", hsts.Score, tc.wantScore)
			}
			if hsts.Severity != tc.wantSeverity {
				t.Errorf("Severity = %q, se esperaba %q", hsts.Severity, tc.wantSeverity)
			}

			hasPlainHTTPIssue := false
			for _, issue := range hsts.Issues {
				if issue == IssueHSTSOnPlainHTTP {
					hasPlainHTTPIssue = true
				}
			}
			if hasPlainHTTPIssue != tc.wantPlainHTTP {
				t.Errorf("issue %q presente = %v, se esperaba %v", IssueHSTSOnPlainHTTP, hasPlainHTTPIssue, tc.wantPlainHTTP)
			}
		})
	}
}
