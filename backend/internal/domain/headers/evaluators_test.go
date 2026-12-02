package headers

import (
	"testing"

	"http-hardening-inspector/backend/internal/domain"
)

type evaluatorCase struct {
	name        string
	id          string
	values      []string
	wantScore   int
	wantSev     domain.Severity
	wantPresent bool
	wantIssues  int
}

func TestEvaluators(t *testing.T) {
	byID := make(map[string]Evaluator)
	for _, evaluator := range All() {
		byID[evaluator.ID()] = evaluator
	}

	cases := []evaluatorCase{
		{
			name:       "csp ausente",
			id:         "content-security-policy",
			values:     nil,
			wantScore:  0,
			wantSev:    domain.SeverityHigh,
			wantIssues: 1,
		},
		{
			name:        "csp optimo",
			id:          "content-security-policy",
			values:      []string{"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"},
			wantScore:   30,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "csp sin script-src",
			id:          "content-security-policy",
			values:      []string{"default-src 'self'; object-src 'none'; base-uri 'self'"},
			wantScore:   26,
			wantSev:     domain.SeverityLow,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:        "csp debil",
			id:          "content-security-policy",
			values:      []string{"default-src *; script-src 'unsafe-inline' 'unsafe-eval' data:; object-src 'none'"},
			wantScore:   0,
			wantSev:     domain.SeverityHigh,
			wantPresent: true,
			wantIssues:  5,
		},
		{
			name:        "csp solo default-src",
			id:          "content-security-policy",
			values:      []string{"default-src 'self'"},
			wantScore:   21,
			wantSev:     domain.SeverityLow,
			wantPresent: true,
			wantIssues:  3,
		},
		{
			name:       "hsts ausente",
			id:         "strict-transport-security",
			values:     []string{},
			wantScore:  0,
			wantSev:    domain.SeverityHigh,
			wantIssues: 1,
		},
		{
			name:        "hsts optimo",
			id:          "strict-transport-security",
			values:      []string{"max-age=31536000; includeSubDomains; preload"},
			wantScore:   25,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "hsts max-age entre seis meses y un ano",
			id:          "strict-transport-security",
			values:      []string{"max-age=20000000; includeSubDomains; preload"},
			wantScore:   20,
			wantSev:     domain.SeverityLow,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:        "hsts max-age corto con atributos",
			id:          "strict-transport-security",
			values:      []string{"max-age=300; includeSubDomains; preload"},
			wantScore:   10,
			wantSev:     domain.SeverityMedium,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:        "hsts debil",
			id:          "strict-transport-security",
			values:      []string{"max-age=300"},
			wantScore:   5,
			wantSev:     domain.SeverityHigh,
			wantPresent: true,
			wantIssues:  3,
		},
		{
			name:        "hsts sin includeSubDomains ni preload",
			id:          "strict-transport-security",
			values:      []string{"max-age=31536000"},
			wantScore:   20,
			wantSev:     domain.SeverityLow,
			wantPresent: true,
			wantIssues:  2,
		},
		{
			name:        "hsts sin max-age",
			id:          "strict-transport-security",
			values:      []string{"includeSubDomains; preload"},
			wantScore:   0,
			wantSev:     domain.SeverityHigh,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:        "hsts max-age no numerico",
			id:          "strict-transport-security",
			values:      []string{"max-age=abc; includeSubDomains; preload"},
			wantScore:   0,
			wantSev:     domain.SeverityHigh,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:        "hsts max-age entre comillas",
			id:          "strict-transport-security",
			values:      []string{"max-age=\"31536000\"; includeSubDomains; preload"},
			wantScore:   25,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:       "permissions-policy ausente",
			id:         "permissions-policy",
			values:     nil,
			wantScore:  0,
			wantSev:    domain.SeverityMedium,
			wantIssues: 1,
		},
		{
			name:        "permissions-policy optimo",
			id:          "permissions-policy",
			values:      []string{"camera=(), microphone=(), geolocation=()"},
			wantScore:   15,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "permissions-policy con self",
			id:          "permissions-policy",
			values:      []string{"geolocation=(self), camera=(self), microphone=()"},
			wantScore:   15,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "permissions-policy debil",
			id:          "permissions-policy",
			values:      []string{"camera=*, microphone=*, geolocation=*"},
			wantScore:   0,
			wantSev:     domain.SeverityMedium,
			wantPresent: true,
			wantIssues:  3,
		},
		{
			name:        "permissions-policy parcial",
			id:          "permissions-policy",
			values:      []string{"camera=(), microphone=(), geolocation=*"},
			wantScore:   0,
			wantSev:     domain.SeverityMedium,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:       "x-frame-options ausente",
			id:         "x-frame-options",
			values:     nil,
			wantScore:  0,
			wantSev:    domain.SeverityMedium,
			wantIssues: 2,
		},
		{
			name:        "x-frame-options vacio",
			id:          "x-frame-options",
			values:      []string{"   "},
			wantScore:   0,
			wantSev:     domain.SeverityMedium,
			wantPresent: false,
			wantIssues:  2,
		},
		{
			name:        "x-frame-options deny",
			id:          "x-frame-options",
			values:      []string{"DENY"},
			wantScore:   10,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "x-frame-options sameorigin",
			id:          "x-frame-options",
			values:      []string{"SAMEORIGIN"},
			wantScore:   10,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "x-frame-options valor no valido",
			id:          "x-frame-options",
			values:      []string{"ALLOW-FROM https://example.com"},
			wantScore:   3,
			wantSev:     domain.SeverityMedium,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:       "x-content-type-options ausente",
			id:         "x-content-type-options",
			values:     nil,
			wantScore:  0,
			wantSev:    domain.SeverityMedium,
			wantIssues: 1,
		},
		{
			name:        "x-content-type-options optimo",
			id:          "x-content-type-options",
			values:      []string{"nosniff"},
			wantScore:   10,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "x-content-type-options mayusculas",
			id:          "x-content-type-options",
			values:      []string{"NoSniff"},
			wantScore:   10,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "x-content-type-options debil",
			id:          "x-content-type-options",
			values:      []string{"sniff"},
			wantScore:   0,
			wantSev:     domain.SeverityMedium,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:       "referrer-policy ausente",
			id:         "referrer-policy",
			values:     nil,
			wantScore:  0,
			wantSev:    domain.SeverityLow,
			wantIssues: 1,
		},
		{
			name:        "referrer-policy optimo",
			id:          "referrer-policy",
			values:      []string{"strict-origin-when-cross-origin"},
			wantScore:   10,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "referrer-policy no-referrer",
			id:          "referrer-policy",
			values:      []string{"no-referrer"},
			wantScore:   10,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "referrer-policy lista usa el ultimo token",
			id:          "referrer-policy",
			values:      []string{"no-referrer, strict-origin-when-cross-origin"},
			wantScore:   10,
			wantSev:     domain.SeverityInfo,
			wantPresent: true,
			wantIssues:  0,
		},
		{
			name:        "referrer-policy no-referrer-when-downgrade",
			id:          "referrer-policy",
			values:      []string{"no-referrer-when-downgrade"},
			wantScore:   4,
			wantSev:     domain.SeverityLow,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:        "referrer-policy unsafe-url",
			id:          "referrer-policy",
			values:      []string{"unsafe-url"},
			wantScore:   0,
			wantSev:     domain.SeverityMedium,
			wantPresent: true,
			wantIssues:  1,
		},
		{
			name:        "referrer-policy desconocida",
			id:          "referrer-policy",
			values:      []string{"no-referrer-please"},
			wantScore:   3,
			wantSev:     domain.SeverityLow,
			wantPresent: true,
			wantIssues:  1,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			evaluator, ok := byID[tc.id]
			if !ok {
				t.Fatalf("no existe evaluador con id %q", tc.id)
			}

			finding := evaluator.Evaluate(tc.values)

			if finding.Header != tc.id {
				t.Errorf("Header = %q, se esperaba %q", finding.Header, tc.id)
			}
			if finding.Max != evaluator.MaxScore() {
				t.Errorf("Max = %d, se esperaba %d", finding.Max, evaluator.MaxScore())
			}
			if finding.Issues == nil {
				t.Error("Issues es nil, se esperaba un slice vacio")
			}
			if finding.Score < 0 || finding.Score > finding.Max {
				t.Errorf("Score = %d fuera del rango [0, %d]", finding.Score, finding.Max)
			}
			if finding.Score != tc.wantScore {
				t.Errorf("Score = %d, se esperaba %d", finding.Score, tc.wantScore)
			}
			if finding.Severity != tc.wantSev {
				t.Errorf("Severity = %q, se esperaba %q", finding.Severity, tc.wantSev)
			}
			if finding.Present != tc.wantPresent {
				t.Errorf("Present = %v, se esperaba %v", finding.Present, tc.wantPresent)
			}
			if len(finding.Issues) != tc.wantIssues {
				t.Errorf("len(Issues) = %d, se esperaban %d (%v)", len(finding.Issues), tc.wantIssues, finding.Issues)
			}
			if finding.Recommendation == "" {
				t.Error("Recommendation esta vacia")
			}
			if !finding.Present && finding.Score != 0 {
				t.Errorf("finding ausente con Score = %d", finding.Score)
			}
		})
	}
}

func TestEvaluatorsWithoutValue(t *testing.T) {
	for _, evaluator := range All() {
		finding := evaluator.Evaluate(nil)
		if finding.Present {
			t.Errorf("%s: Present = true sin valores", evaluator.ID())
		}
		if finding.Score != 0 {
			t.Errorf("%s: Score = %d sin valores", evaluator.ID(), finding.Score)
		}
		if finding.Issues == nil || len(finding.Issues) == 0 {
			t.Errorf("%s: se esperaba al menos un issue", evaluator.ID())
		}
		if finding.Value != "" {
			t.Errorf("%s: Value = %q, se esperaba vacio", evaluator.ID(), finding.Value)
		}
		if finding.Max != evaluator.MaxScore() {
			t.Errorf("%s: Max = %d, se esperaba %d", evaluator.ID(), finding.Max, evaluator.MaxScore())
		}
		if finding.Header != evaluator.ID() {
			t.Errorf("%s: Header = %q", evaluator.ID(), finding.Header)
		}
	}
}

func TestCSPRecommendation(t *testing.T) {
	want := "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"
	finding := cspEvaluator{}.Evaluate(nil)
	if finding.Recommendation != want {
		t.Errorf("Recommendation = %q, se esperaba %q", finding.Recommendation, want)
	}
}

func TestHSTSRecommendation(t *testing.T) {
	want := "max-age=31536000; includeSubDomains; preload"
	finding := hstsEvaluator{}.Evaluate(nil)
	if finding.Recommendation != want {
		t.Errorf("Recommendation = %q, se esperaba %q", finding.Recommendation, want)
	}
	finding = hstsEvaluator{}.Evaluate([]string{"max-age=100; includeSubDomains; preload"})
	if finding.Score != 10 {
		t.Errorf("Score = %d, se esperaba 10", finding.Score)
	}
}

func TestXFrameOptionsRecommendation(t *testing.T) {
	want := "DENY (o la directiva CSP frame-ancestors 'none')"
	finding := xFrameOptionsEvaluator{}.Evaluate(nil)
	if finding.Recommendation != want {
		t.Errorf("Recommendation = %q, se esperaba %q", finding.Recommendation, want)
	}
}
