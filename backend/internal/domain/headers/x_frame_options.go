package headers

import (
	"strings"

	"http-hardening-inspector/backend/internal/domain"
)

const xFrameOptionsRecommendation = "DENY (o la directiva CSP frame-ancestors 'none')"

type xFrameOptionsEvaluator struct{}

func (xFrameOptionsEvaluator) ID() string {
	return "x-frame-options"
}

func (xFrameOptionsEvaluator) MaxScore() int {
	return 10
}

func (e xFrameOptionsEvaluator) Evaluate(values []string) domain.Finding {
	finding := domain.Finding{
		Header:         e.ID(),
		Max:            e.MaxScore(),
		Issues:         []string{},
		Recommendation: xFrameOptionsRecommendation,
	}

	value, ok := headerValue(values)
	if !ok {
		finding.Severity = domain.SeverityMedium
		finding.Issues = append(finding.Issues, "No se envia X-Frame-Options")
		finding.Issues = append(finding.Issues, "Puedes cubrir este control con CSP frame-ancestors 'none'")
		return finding
	}

	finding.Present = true
	finding.Value = value

	switch strings.ToLower(value) {
	case "deny", "sameorigin":
		finding.Score = e.MaxScore()
		finding.Severity = domain.SeverityInfo
	default:
		finding.Score = 3
		finding.Severity = domain.SeverityMedium
		finding.Issues = append(finding.Issues, "Valor no valido: usa DENY o SAMEORIGIN")
	}

	return finding
}
