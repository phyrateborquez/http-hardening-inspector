package app

import (
	"context"
	"errors"
)

var (
	ErrInvalidURL    = errors.New("invalid_url")
	ErrBlockedTarget = errors.New("blocked_target")
	ErrUpstream      = errors.New("upstream_error")
	ErrTimeout       = errors.New("timeout")
)

type FetchResult struct {
	FinalURL  string
	Redirects []string
	Headers   map[string][]string
}

type HeaderFetcher interface {
	Fetch(ctx context.Context, rawURL string) (FetchResult, error)
}
