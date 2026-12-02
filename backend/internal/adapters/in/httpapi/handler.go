package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"http-hardening-inspector/backend/internal/app"
	"http-hardening-inspector/backend/internal/domain"
)

type Inspector interface {
	Inspect(ctx context.Context, rawURL string) (domain.Report, error)
}

const MaxBodyBytes = 4096

const (
	inspectPath    = "/api/inspect"
	inspectTimeout = 10 * time.Second
	jsonMediaType  = "application/json"
	jsonContentTyp = "application/json; charset=utf-8"
)

type inspectRequest struct {
	URL string `json:"url"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func NewHandler(inspector Inspector) http.Handler {
	return NewHandlerWithLimiter(inspector, nil)
}

func NewHandlerWithLimiter(inspector Inspector, limiter *Limiter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(inspectPath, func(w http.ResponseWriter, r *http.Request) {
		handleInspect(w, r, inspector)
	})

	var handler http.Handler = mux
	if limiter != nil {
		handler = withRateLimit(handler, limiter)
	}

	return withSecurityHeaders(handler)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		header.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		header.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func handleInspect(w http.ResponseWriter, r *http.Request, inspector Inspector) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	if !isJSONContentType(r.Header.Get("Content-Type")) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type")
		return
	}

	body := http.MaxBytesReader(w, r.Body, MaxBodyBytes)
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()

	var request inspectRequest
	if err := decoder.Decode(&request); err != nil {
		writeBodyError(w, err)
		return
	}

	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeBodyError(w, err)
		return
	}

	rawURL := strings.TrimSpace(request.URL)
	if rawURL == "" {
		writeError(w, http.StatusBadRequest, "invalid_url")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), inspectTimeout)
	defer cancel()

	report, err := inspector.Inspect(ctx, rawURL)
	if err != nil {
		writeInspectorError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, report)
}

func isJSONContentType(value string) bool {
	mediaType, _, _ := strings.Cut(value, ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), jsonMediaType)
}

func writeBodyError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large")
		return
	}
	writeError(w, http.StatusBadRequest, "invalid_request")
}

func writeInspectorError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, app.ErrInvalidURL):
		writeError(w, http.StatusBadRequest, "invalid_url")
	case errors.Is(err, app.ErrBlockedTarget):
		writeError(w, http.StatusUnprocessableEntity, "blocked_target")
	case errors.Is(err, app.ErrTimeout):
		writeError(w, http.StatusGatewayTimeout, "timeout")
	case errors.Is(err, app.ErrUpstream):
		writeError(w, http.StatusBadGateway, "upstream_error")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, errorResponse{Error: code})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", jsonContentTyp)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"internal_error"}`))
		return
	}
	w.Header().Set("Content-Type", jsonContentTyp)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
