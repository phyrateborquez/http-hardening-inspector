package scoring

import (
	"testing"

	"http-hardening-inspector/backend/internal/domain"
)

func present(header string, score, max int, value string) domain.Finding {
	return domain.Finding{
		Header:   header,
		Present:  true,
		Value:    value,
		Score:    score,
		Max:      max,
		Severity: domain.SeverityMedium,
	}
}

func hardenizado(score int) []domain.Finding {
	return []domain.Finding{present("x-content-type-options", score, 100, "nosniff")}
}

func perfecto() []domain.Finding {
	return []domain.Finding{
		present("content-security-policy", 40, 40, "default-src 'self'; object-src 'none'; base-uri 'self'"),
		present("strict-transport-security", 30, 30, "max-age=31536000; includeSubDomains; preload"),
		present("x-frame-options", 15, 15, "DENY"),
		present("x-content-type-options", 15, 15, "nosniff"),
	}
}

func TestThresholdsOrdenados(t *testing.T) {
	if len(Thresholds) != 5 {
		t.Fatalf("se esperaban 5 umbrales, se obtuvieron %d", len(Thresholds))
	}
	for i := 1; i < len(Thresholds); i++ {
		if Thresholds[i-1].MinScore <= Thresholds[i].MinScore {
			t.Fatalf("los umbrales no estan en orden descendente en el indice %d", i)
		}
	}
	if Thresholds[0].Grade != domain.GradeAPlus {
		t.Fatalf("el umbral mayor debe ser A+, se obtuvo %q", Thresholds[0].Grade)
	}
}

func TestTotalYGrade(t *testing.T) {
	casos := []struct {
		nombre    string
		findings  []domain.Finding
		wantTotal int
		wantGrade domain.Grade
	}{
		{"cien perfecto", perfecto(), 100, domain.GradeAPlus},
		{"csp debil con unsafe-inline", []domain.Finding{
			present("content-security-policy", 40, 40, "default-src 'self' 'unsafe-inline'"),
			present("strict-transport-security", 30, 30, "max-age=31536000; includeSubDomains; preload"),
			present("x-frame-options", 15, 15, "DENY"),
			present("x-content-type-options", 10, 15, "nosniff"),
		}, 95, domain.GradeA},
		{"csp con unsafe-eval", []domain.Finding{
			present("content-security-policy", 40, 40, "script-src 'self' 'unsafe-eval'"),
			present("strict-transport-security", 30, 30, "max-age=31536000; preload"),
			present("x-frame-options", 30, 30, "DENY"),
		}, 100, domain.GradeA},
		{"csp ausente en total alto", []domain.Finding{
			present("strict-transport-security", 30, 30, "max-age=31536000; preload"),
			present("x-frame-options", 35, 35, "DENY"),
			present("x-content-type-options", 35, 35, "nosniff"),
		}, 100, domain.GradeA},
		{"hsts sin preload", []domain.Finding{
			present("content-security-policy", 40, 40, "default-src 'self'"),
			present("strict-transport-security", 30, 30, "max-age=31536000; includeSubDomains"),
			present("x-frame-options", 15, 15, "DENY"),
			present("x-content-type-options", 10, 15, "nosniff"),
		}, 95, domain.GradeA},
		{"csp con score parcial", []domain.Finding{
			present("content-security-policy", 35, 40, "default-src 'self'"),
			present("strict-transport-security", 30, 30, "max-age=31536000; preload"),
			present("x-frame-options", 15, 15, "DENY"),
			present("x-content-type-options", 15, 15, "nosniff"),
		}, 95, domain.GradeA},
		{"noventa y cuatro", hardenizado(94), 94, domain.GradeA},
		{"ochenta y cinco", hardenizado(85), 85, domain.GradeA},
		{"setenta", hardenizado(70), 70, domain.GradeB},
		{"cincuenta y cinco", hardenizado(55), 55, domain.GradeC},
		{"cuarenta", hardenizado(40), 40, domain.GradeD},
		{"treinta y nueve", hardenizado(39), 39, domain.GradeF},
		{"cero", hardenizado(0), 0, domain.GradeF},
		{"lista vacia", []domain.Finding{}, 0, domain.GradeF},
		{"lista nula", nil, 0, domain.GradeF},
		{"score por encima del maximo", []domain.Finding{
			present("x-frame-options", 500, 10, "DENY"),
			present("referrer-policy", -5, 10, "no-referrer"),
			present("x-content-type-options", 20, 0, "nosniff"),
		}, 10, domain.GradeF},
		{"total clampeado a cien", []domain.Finding{
			present("x-frame-options", 100, 100, "DENY"),
			present("x-content-type-options", 100, 100, "nosniff"),
		}, 100, domain.GradeA},
		{"score negativo clampeado a cero", []domain.Finding{
			present("x-frame-options", -50, 40, "DENY"),
			present("referrer-policy", 40, 40, "no-referrer"),
		}, 40, domain.GradeD},
	}

	for _, caso := range casos {
		t.Run(caso.nombre, func(t *testing.T) {
			total := Total(caso.findings)
			if total != caso.wantTotal {
				t.Fatalf("Total = %d, se esperaba %d", total, caso.wantTotal)
			}
			grade := Grade(caso.findings)
			if grade != caso.wantGrade {
				t.Fatalf("Grade = %q, se esperaba %q", grade, caso.wantGrade)
			}
			totalEval, gradeEval := Evaluate(caso.findings)
			if totalEval != caso.wantTotal || gradeEval != caso.wantGrade {
				t.Fatalf("Evaluate = (%d, %q), se esperaba (%d, %q)", totalEval, gradeEval, caso.wantTotal, caso.wantGrade)
			}
		})
	}
}

func TestTotalClampPorFinding(t *testing.T) {
	findings := []domain.Finding{
		{Header: "a", Score: 50, Max: 10},
		{Header: "b", Score: -50, Max: 10},
		{Header: "c", Score: 99, Max: 0},
	}
	if got := Total(findings); got != 10 {
		t.Fatalf("Total = %d, se esperaba 10", got)
	}
}

func TestGradeNoDependeDeMayusculas(t *testing.T) {
	findings := []domain.Finding{
		present("Content-Security-Policy", 40, 40, "default-src 'self'"),
		present("Strict-Transport-Security", 30, 30, "max-age=31536000; Preload"),
		present("X-Frame-Options", 15, 15, "DENY"),
		present("X-Content-Type-Options", 15, 15, "nosniff"),
	}
	if got := Grade(findings); got != domain.GradeAPlus {
		t.Fatalf("Grade = %q, se esperaba %q", got, domain.GradeAPlus)
	}
}
