package headers

import (
	"strings"

	"http-hardening-inspector/backend/internal/domain"
)

const xContentTypeOptionsRecommendation = "nosniff"

type xContentTypeOptionsEvaluator struct{}

func (xContentTypeOptionsEvaluator) ID() string {
	return "x-content-type-options"
}

func (xContentTypeOptionsEvaluator) MaxScore() int {
	return 10
}

func (e xContentTypeOptionsEvaluator) Evaluate(values []string) domain.Finding {
	finding := domain.Finding{
		Header:         e.ID(),
		Max:            e.MaxScore(),
		Issues:         []string{},
		Recommendation: xContentTypeOptionsRecommendation,
	}

	value, ok := headerValue(values)
	if !ok {
		finding.Severity = domain.SeverityMedium
		finding.Issues = append(finding.Issues, "No se envia X-Content-Type-Options")
		return finding
	}

	finding.Present = true
	finding.Value = value

	if strings.EqualFold(value, "nosniff") {
		finding.Score = e.MaxScore()
		finding.Severity = domain.SeverityInfo
		return finding
	}

	finding.Severity = domain.SeverityMedium
	finding.Issues = append(finding.Issues, "Valor no valido: el unico valor admitido es nosniff")
	return finding
}
