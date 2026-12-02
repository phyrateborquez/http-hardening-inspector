package headers

import (
	"strings"

	"http-hardening-inspector/backend/internal/domain"
)

const permissionsPolicyRecommendation = "camera=(), microphone=(), geolocation=()"

var permissionsPolicyFeatures = []string{"camera", "microphone", "geolocation"}

type permissionsPolicyEvaluator struct{}

func (permissionsPolicyEvaluator) ID() string {
	return "permissions-policy"
}

func (permissionsPolicyEvaluator) MaxScore() int {
	return 15
}

func (e permissionsPolicyEvaluator) Evaluate(values []string) domain.Finding {
	finding := domain.Finding{
		Header:         e.ID(),
		Max:            e.MaxScore(),
		Issues:         []string{},
		Recommendation: permissionsPolicyRecommendation,
	}

	value, ok := headerValue(values)
	if !ok {
		finding.Severity = domain.SeverityMedium
		finding.Issues = append(finding.Issues, "No se envia Permissions-Policy")
		return finding
	}

	finding.Present = true
	finding.Value = value

	score := 8
	unrestricted := 0
	for _, feature := range permissionsPolicyFeatures {
		if !featureRestricted(value, feature) {
			unrestricted++
			finding.Issues = append(finding.Issues, "No restringe "+feature)
		}
	}
	if unrestricted == 0 {
		score = e.MaxScore()
	} else {
		score -= 8 * unrestricted
	}

	finding.Score = clampScore(score, e.MaxScore())
	finding.Severity = permissionsPolicySeverity(finding.Score)
	return finding
}

func permissionsPolicySeverity(score int) domain.Severity {
	switch {
	case score < 8:
		return domain.SeverityMedium
	case score < 15:
		return domain.SeverityLow
	default:
		return domain.SeverityInfo
	}
}

func featureRestricted(value string, feature string) bool {
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		name, raw, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(name)) != feature {
			continue
		}
		return isRestrictiveAllowList(raw)
	}
	return false
}

func isRestrictiveAllowList(raw string) bool {
	allowList := strings.TrimSpace(raw)
	if len(allowList) < 2 || allowList[0] != '(' || allowList[len(allowList)-1] != ')' {
		return false
	}
	inner := strings.TrimSpace(allowList[1 : len(allowList)-1])
	if inner == "" {
		return true
	}
	return strings.EqualFold(inner, "self")
}
