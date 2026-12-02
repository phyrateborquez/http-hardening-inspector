package headers

import (
	"strings"

	"http-hardening-inspector/backend/internal/domain"
)

const cspRecommendation = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests"

type cspEvaluator struct{}

func (cspEvaluator) ID() string {
	return "content-security-policy"
}

func (cspEvaluator) MaxScore() int {
	return 30
}

func (e cspEvaluator) Evaluate(values []string) domain.Finding {
	finding := domain.Finding{
		Header:         e.ID(),
		Max:            e.MaxScore(),
		Issues:         []string{},
		Recommendation: cspRecommendation,
	}

	value, ok := headerValue(values)
	if !ok {
		finding.Severity = domain.SeverityHigh
		finding.Issues = append(finding.Issues, "No se envia Content-Security-Policy")
		return finding
	}

	finding.Present = true
	finding.Value = value

	score := e.MaxScore()
	lower := strings.ToLower(value)
	directives := parseDirectives(lower)

	if strings.Contains(lower, "unsafe-inline") {
		score -= 10
		finding.Issues = append(finding.Issues, "Permite 'unsafe-inline'")
	}
	if strings.Contains(lower, "unsafe-eval") {
		score -= 8
		finding.Issues = append(finding.Issues, "Permite 'unsafe-eval'")
	}
	if usesWildcardSource(directives) {
		score -= 6
		finding.Issues = append(finding.Issues, "Alguna directiva usa '*' como fuente")
	}
	if hasSource(directives["script-src"], "data:") {
		score -= 4
		finding.Issues = append(finding.Issues, "script-src admite el esquema data:")
	}

	_, hasDefaultSrc := directives["default-src"]
	_, hasScriptSrc := directives["script-src"]
	if !hasDefaultSrc || !hasScriptSrc {
		score -= 4
		if !hasDefaultSrc {
			finding.Issues = append(finding.Issues, "Falta la directiva default-src")
		}
		if !hasScriptSrc {
			finding.Issues = append(finding.Issues, "Falta la directiva script-src")
		}
	}
	if _, hasObjectSrc := directives["object-src"]; !hasObjectSrc {
		score -= 3
		finding.Issues = append(finding.Issues, "Falta la directiva object-src")
	}
	if _, hasBaseURI := directives["base-uri"]; !hasBaseURI {
		score -= 2
		finding.Issues = append(finding.Issues, "Falta la directiva base-uri")
	}

	finding.Score = clampScore(score, e.MaxScore())
	finding.Severity = cspSeverity(finding.Score)
	return finding
}

func cspSeverity(score int) domain.Severity {
	switch {
	case score < 10:
		return domain.SeverityHigh
	case score < 20:
		return domain.SeverityMedium
	case score < 30:
		return domain.SeverityLow
	default:
		return domain.SeverityInfo
	}
}

func usesWildcardSource(directives map[string][]string) bool {
	for _, sources := range directives {
		if hasSource(sources, "*") {
			return true
		}
	}
	return false
}

func hasSource(sources []string, source string) bool {
	for _, candidate := range sources {
		if strings.EqualFold(candidate, source) {
			return true
		}
	}
	return false
}
