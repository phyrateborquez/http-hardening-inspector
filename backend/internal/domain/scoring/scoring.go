package scoring

import (
	"strings"

	"http-hardening-inspector/backend/internal/domain"
)

type Threshold struct {
	MinScore int
	Grade    domain.Grade
}

var Thresholds = []Threshold{
	{MinScore: 95, Grade: domain.GradeAPlus},
	{MinScore: 85, Grade: domain.GradeA},
	{MinScore: 70, Grade: domain.GradeB},
	{MinScore: 55, Grade: domain.GradeC},
	{MinScore: 40, Grade: domain.GradeD},
}

const (
	minTotal = 0
	maxTotal = 100
)

func clamp(value, low, high int) int {
	if value < low {
		return low
	}
	if value > high {
		return high
	}
	return value
}

func Total(findings []domain.Finding) int {
	total := 0
	for _, f := range findings {
		if f.Max <= 0 {
			continue
		}
		total += clamp(f.Score, 0, f.Max)
	}
	return clamp(total, minTotal, maxTotal)
}

func lookup(findings []domain.Finding, header string) (domain.Finding, bool) {
	for _, f := range findings {
		if strings.EqualFold(strings.TrimSpace(f.Header), header) {
			return f, true
		}
	}
	return domain.Finding{}, false
}

func cspIsStrict(findings []domain.Finding) bool {
	f, ok := lookup(findings, "content-security-policy")
	if !ok {
		return false
	}
	if f.Max <= 0 || f.Score != f.Max {
		return false
	}
	value := strings.ToLower(f.Value)
	if strings.Contains(value, "unsafe-inline") || strings.Contains(value, "unsafe-eval") {
		return false
	}
	return true
}

func hstsHasPreload(findings []domain.Finding) bool {
	f, ok := lookup(findings, "strict-transport-security")
	if !ok {
		return false
	}
	return strings.Contains(strings.ToLower(f.Value), "preload")
}

func Grade(findings []domain.Finding) domain.Grade {
	total := Total(findings)

	grade := domain.GradeF
	for _, t := range Thresholds {
		if total >= t.MinScore {
			grade = t.Grade
			break
		}
	}

	if grade == domain.GradeAPlus && (!cspIsStrict(findings) || !hstsHasPreload(findings)) {
		grade = domain.GradeA
	}

	return grade
}

func Evaluate(findings []domain.Finding) (int, domain.Grade) {
	return Total(findings), Grade(findings)
}
