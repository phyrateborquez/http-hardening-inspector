package headers

import (
	"strings"

	"http-hardening-inspector/backend/internal/domain"
)

type Evaluator interface {
	ID() string
	MaxScore() int
	Evaluate(values []string) domain.Finding
}

type Context struct {
	Scheme string
}

type schemePolicy struct {
	Header   string
	Applies  func(Context) bool
	Score    int
	Severity domain.Severity
	Issue    string
}

var schemePolicies = []schemePolicy{
	{
		Header:   "strict-transport-security",
		Applies:  func(ctx Context) bool { return strings.EqualFold(strings.TrimSpace(ctx.Scheme), "http") },
		Score:    0,
		Severity: domain.SeverityHigh,
		Issue:    IssueHSTSOnPlainHTTP,
	},
}

func All() []Evaluator {
	return []Evaluator{
		cspEvaluator{},
		hstsEvaluator{},
		permissionsPolicyEvaluator{},
		xFrameOptionsEvaluator{},
		xContentTypeOptionsEvaluator{},
		referrerPolicyEvaluator{},
	}
}

func EvaluateAll(h map[string][]string, ctx Context) []domain.Finding {
	normalized := normalizeKeys(h)

	evaluators := All()
	findings := make([]domain.Finding, 0, len(evaluators))
	for _, evaluator := range evaluators {
		finding := evaluator.Evaluate(normalized[evaluator.ID()])
		findings = append(findings, applySchemePolicies(finding, ctx))
	}
	return findings
}

func applySchemePolicies(finding domain.Finding, ctx Context) domain.Finding {
	for _, policy := range schemePolicies {
		if finding.Header != policy.Header || !finding.Present || !policy.Applies(ctx) {
			continue
		}

		finding.Score = policy.Score
		finding.Severity = policy.Severity
		finding.Issues = append(finding.Issues, policy.Issue)
	}

	return finding
}

func normalizeKeys(h map[string][]string) map[string][]string {
	normalized := make(map[string][]string, len(h))
	for key, values := range h {
		name := strings.ToLower(strings.TrimSpace(key))
		normalized[name] = append(normalized[name], values...)
	}
	return normalized
}
