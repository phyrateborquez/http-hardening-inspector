package headers

import (
	"http-hardening-inspector/backend/internal/domain"
)

const referrerPolicyRecommendation = "strict-origin-when-cross-origin"

type referrerPolicyEvaluator struct{}

func (referrerPolicyEvaluator) ID() string {
	return "referrer-policy"
}

func (referrerPolicyEvaluator) MaxScore() int {
	return 10
}

func (e referrerPolicyEvaluator) Evaluate(values []string) domain.Finding {
	finding := domain.Finding{
		Header:         e.ID(),
		Max:            e.MaxScore(),
		Issues:         []string{},
		Recommendation: referrerPolicyRecommendation,
	}

	value, ok := headerValue(values)
	if !ok {
		finding.Severity = domain.SeverityLow
		finding.Issues = append(finding.Issues, "No se envia Referrer-Policy")
		return finding
	}

	finding.Present = true
	finding.Value = value

	switch lastListToken(value) {
	case "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin":
		finding.Score = e.MaxScore()
		finding.Severity = domain.SeverityInfo
	case "no-referrer-when-downgrade":
		finding.Score = 4
		finding.Severity = domain.SeverityLow
		finding.Issues = append(finding.Issues, "Filtra la URL completa hacia destinos HTTPS")
	case "unsafe-url":
		finding.Score = 0
		finding.Severity = domain.SeverityMedium
		finding.Issues = append(finding.Issues, "unsafe-url envia la URL completa en todos los casos")
	default:
		finding.Score = 3
		finding.Severity = domain.SeverityLow
		finding.Issues = append(finding.Issues, "Politica desconocida")
	}

	return finding
}
