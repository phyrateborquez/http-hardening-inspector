package app

import (
	"context"
	"net/url"
	"strings"

	"http-hardening-inspector/backend/internal/domain"
	"http-hardening-inspector/backend/internal/domain/headers"
	"http-hardening-inspector/backend/internal/domain/remediation"
	"http-hardening-inspector/backend/internal/domain/scoring"
)

const maxURLLength = 2048

type Inspector struct {
	fetcher HeaderFetcher
}

func NewInspector(fetcher HeaderFetcher) *Inspector {
	return &Inspector{fetcher: fetcher}
}

func (i *Inspector) Inspect(ctx context.Context, rawURL string) (domain.Report, error) {
	target := strings.TrimSpace(rawURL)

	if err := validateTarget(target); err != nil {
		return domain.Report{}, err
	}

	result, err := i.fetcher.Fetch(ctx, target)
	if err != nil {
		return domain.Report{}, err
	}

	finalURL := result.FinalURL
	if finalURL == "" {
		finalURL = target
	}

	scheme := ""
	if parsed, err := url.Parse(finalURL); err == nil {
		scheme = strings.ToLower(parsed.Scheme)
	}

	findings := headers.EvaluateAll(result.Headers, headers.Context{Scheme: scheme})
	score, grade := scoring.Evaluate(findings)

	redirects := result.Redirects
	if redirects == nil {
		redirects = []string{}
	}

	return domain.Report{
		URL:         target,
		FinalURL:    finalURL,
		Redirects:   redirects,
		Score:       score,
		Grade:       grade,
		Findings:    findings,
		Remediation: remediation.Generate(findings),
	}, nil
}

func validateTarget(target string) error {
	if target == "" || len(target) > maxURLLength {
		return ErrInvalidURL
	}

	parsed, err := url.Parse(target)
	if err != nil {
		return ErrInvalidURL
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ErrInvalidURL
	}

	if parsed.Hostname() == "" {
		return ErrInvalidURL
	}

	return nil
}
