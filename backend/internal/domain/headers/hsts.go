package headers

import (
	"http-hardening-inspector/backend/internal/domain"
)

const hstsRecommendation = "max-age=31536000; includeSubDomains; preload"

const IssueHSTSOnPlainHTTP = "HSTS se ignora en HTTP sin TLS"

const (
	hstsHalfYear = 15552000
	hstsFullYear = 31536000
)

type hstsEvaluator struct{}

func (hstsEvaluator) ID() string {
	return "strict-transport-security"
}

func (hstsEvaluator) MaxScore() int {
	return 25
}

func (e hstsEvaluator) Evaluate(values []string) domain.Finding {
	finding := domain.Finding{
		Header:         e.ID(),
		Max:            e.MaxScore(),
		Issues:         []string{},
		Recommendation: hstsRecommendation,
	}

	value, ok := headerValue(values)
	if !ok {
		finding.Severity = domain.SeverityHigh
		finding.Issues = append(finding.Issues, "No se envia Strict-Transport-Security")
		return finding
	}

	finding.Present = true
	finding.Value = value

	score := e.MaxScore()

	maxAge, found, valid := parseMaxAge(value)
	switch {
	case !found:
		score = 0
		finding.Issues = append(finding.Issues, "Falta el atributo max-age")
	case !valid:
		score = 0
		finding.Issues = append(finding.Issues, "max-age no es un entero valido")
	case maxAge < hstsHalfYear:
		score -= 15
		finding.Issues = append(finding.Issues, "max-age es menor de 15552000 segundos (6 meses)")
	case maxAge < hstsFullYear:
		score -= 5
		finding.Issues = append(finding.Issues, "max-age es menor de 31536000 segundos (1 ano)")
	}

	if found && valid {
		if !hasDirectiveToken(value, "includeSubDomains") {
			score -= 3
			finding.Issues = append(finding.Issues, "Falta includeSubDomains")
		}
		if !hasDirectiveToken(value, "preload") {
			score -= 2
			finding.Issues = append(finding.Issues, "Falta preload")
		}
	}

	finding.Score = clampScore(score, e.MaxScore())
	finding.Severity = hstsSeverity(finding.Score)
	return finding
}

func hstsSeverity(score int) domain.Severity {
	switch {
	case score < 10:
		return domain.SeverityHigh
	case score < 20:
		return domain.SeverityMedium
	case score < 25:
		return domain.SeverityLow
	default:
		return domain.SeverityInfo
	}
}
