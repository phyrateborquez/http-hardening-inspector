package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"http-hardening-inspector/backend/internal/app"
	"http-hardening-inspector/backend/internal/domain"
)

type fakeInspector struct {
	report domain.Report
	err    error
	calls  int
	last   string
}

func (f *fakeInspector) Inspect(ctx context.Context, rawURL string) (domain.Report, error) {
	f.calls++
	f.last = rawURL
	if f.err != nil {
		return domain.Report{}, f.err
	}
	return f.report, nil
}

var securityHeaders = map[string]string{
	"Content-Security-Policy":   "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
	"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
	"X-Content-Type-Options":    "nosniff",
	"X-Frame-Options":           "DENY",
	"Referrer-Policy":           "no-referrer",
	"Permissions-Policy":        "camera=(), microphone=(), geolocation=()",
	"Cache-Control":             "no-store",
}

func performRequest(handler http.Handler, method, target, body, contentType string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func assertSecurityHeaders(t *testing.T, recorder *httptest.ResponseRecorder) {
	t.Helper()
	for name, want := range securityHeaders {
		if got := recorder.Header().Get(name); got != want {
			t.Fatalf("cabecera %s = %q, se esperaba %q", name, got, want)
		}
	}
}

func assertBody(t *testing.T, recorder *httptest.ResponseRecorder, want string) {
	t.Helper()
	if got := recorder.Body.String(); got != want {
		t.Fatalf("cuerpo = %q, se esperaba %q", got, want)
	}
}

func assertNoLeak(t *testing.T, body string, markers ...string) {
	t.Helper()
	for _, marker := range markers {
		if strings.Contains(body, marker) {
			t.Fatalf("el cuerpo filtra %q: %q", marker, body)
		}
	}
}

func sampleReport() domain.Report {
	return domain.Report{
		URL:       "https://example.com",
		FinalURL:  "https://example.com/",
		Redirects: []string{"http://example.com/", "https://example.com/"},
		Score:     82,
		Grade:     domain.GradeB,
		Findings: []domain.Finding{
			{
				Header:         "Strict-Transport-Security",
				Present:        true,
				Value:          "max-age=31536000",
				Severity:       domain.SeverityHigh,
				Score:          10,
				Max:            10,
				Issues:         []string{},
				Recommendation: "Anade includeSubDomains.",
			},
		},
		Remediation: domain.Remediation{
			Cloudflare: "add_header Strict-Transport-Security",
			Htaccess:   "Header always set Strict-Transport-Security",
		},
	}
}

func TestInspectSuccess(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, "application/json")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusOK)
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	assertSecurityHeaders(t, recorder)

	var report domain.Report
	if err := json.Unmarshal(recorder.Body.Bytes(), &report); err != nil {
		t.Fatalf("el cuerpo no es JSON valido: %v", err)
	}
	if report.Score != 82 {
		t.Fatalf("Score = %d, se esperaba 82", report.Score)
	}
	if report.Grade != domain.GradeB {
		t.Fatalf("Grade = %q, se esperaba %q", report.Grade, domain.GradeB)
	}
	if report.URL != "https://example.com" || report.FinalURL != "https://example.com/" {
		t.Fatalf("URL/FinalURL inesperados: %q %q", report.URL, report.FinalURL)
	}
	if len(report.Findings) != 1 || report.Findings[0].Header != "Strict-Transport-Security" {
		t.Fatalf("findings inesperados: %+v", report.Findings)
	}
	if report.Remediation.Cloudflare != "add_header Strict-Transport-Security" {
		t.Fatalf("remediation inesperada: %+v", report.Remediation)
	}
	if len(report.Redirects) != 2 {
		t.Fatalf("redirects inesperados: %+v", report.Redirects)
	}
	if fake.calls != 1 {
		t.Fatalf("calls = %d, se esperaba 1", fake.calls)
	}
	if fake.last != "https://example.com" {
		t.Fatalf("last = %q", fake.last)
	}
}

func TestInspectSuccessWithCharsetParameter(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, "application/json; charset=utf-8")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusOK)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		recorder := performRequest(handler, method, "/api/inspect", "", "")

		if recorder.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s: status = %d, se esperaba %d", method, recorder.Code, http.StatusMethodNotAllowed)
		}
		if got := recorder.Header().Get("Allow"); got != "POST" {
			t.Fatalf("%s: Allow = %q, se esperaba POST", method, got)
		}
		assertBody(t, recorder, `{"error":"method_not_allowed"}`)
		assertSecurityHeaders(t, recorder)
	}
	if fake.calls != 0 {
		t.Fatalf("calls = %d, se esperaba 0", fake.calls)
	}
}

func TestUnsupportedMediaType(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	for _, contentType := range []string{"text/plain", "application/x-www-form-urlencoded", "application/jsonx"} {
		recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, contentType)

		if recorder.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("%s: status = %d, se esperaba %d", contentType, recorder.Code, http.StatusUnsupportedMediaType)
		}
		assertBody(t, recorder, `{"error":"unsupported_media_type"}`)
		assertSecurityHeaders(t, recorder)
	}
	if fake.calls != 0 {
		t.Fatalf("calls = %d, se esperaba 0", fake.calls)
	}
}

func TestMissingContentTypeRejected(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, "")

	if recorder.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusUnsupportedMediaType)
	}
	if fake.calls != 0 {
		t.Fatalf("calls = %d, se esperaba 0", fake.calls)
	}
}

func TestMalformedJSON(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	cases := []string{
		`{"url":`,
		`{"url": "https://example.com"`,
		`not json`,
		`{} {"url":"https://example.com"}`,
		`{"url":"https://example.com"}{"url":"https://example.com"}`,
		`{"url":123}`,
	}

	for _, body := range cases {
		recorder := performRequest(handler, http.MethodPost, "/api/inspect", body, "application/json")

		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%q: status = %d, se esperaba %d", body, recorder.Code, http.StatusBadRequest)
		}
		assertBody(t, recorder, `{"error":"invalid_request"}`)
		assertSecurityHeaders(t, recorder)
	}
	if fake.calls != 0 {
		t.Fatalf("calls = %d, se esperaba 0", fake.calls)
	}
}

func TestUnknownFieldRejected(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"x","extra":1}`, "application/json")

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusBadRequest)
	}
	assertBody(t, recorder, `{"error":"invalid_request"}`)
	if fake.calls != 0 {
		t.Fatalf("calls = %d, se esperaba 0", fake.calls)
	}
}

func TestBlankURLRejected(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	for _, body := range []string{`{"url":"   "}`, `{"url":""}`, `{"url":"\t\n "}`} {
		recorder := performRequest(handler, http.MethodPost, "/api/inspect", body, "application/json")

		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%q: status = %d, se esperaba %d", body, recorder.Code, http.StatusBadRequest)
		}
		assertBody(t, recorder, `{"error":"invalid_url"}`)
		assertSecurityHeaders(t, recorder)
	}
	if fake.calls != 0 {
		t.Fatalf("calls = %d, se esperaba 0", fake.calls)
	}
}

func TestBlockedTargetResponse(t *testing.T) {
	fake := &fakeInspector{err: app.ErrBlockedTarget}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://10.0.0.5/privado"}`, "application/json")

	if recorder.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusUnprocessableEntity)
	}
	assertBody(t, recorder, `{"error":"blocked_target"}`)
	assertNoLeak(t, recorder.Body.String(), "10.0.", "privado", "https://")
	assertSecurityHeaders(t, recorder)
	if fake.calls != 1 {
		t.Fatalf("calls = %d, se esperaba 1", fake.calls)
	}
}

func TestTimeoutResponse(t *testing.T) {
	fake := &fakeInspector{err: app.ErrTimeout}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, "application/json")

	if recorder.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusGatewayTimeout)
	}
	assertBody(t, recorder, `{"error":"timeout"}`)
	assertSecurityHeaders(t, recorder)
}

func TestUpstreamResponse(t *testing.T) {
	fake := &fakeInspector{err: app.ErrUpstream}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, "application/json")

	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusBadGateway)
	}
	assertBody(t, recorder, `{"error":"upstream_error"}`)
	assertSecurityHeaders(t, recorder)
}

func TestInvalidURLResponse(t *testing.T) {
	fake := &fakeInspector{err: app.ErrInvalidURL}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"example.com"}`, "application/json")

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusBadRequest)
	}
	assertBody(t, recorder, `{"error":"invalid_url"}`)
	assertSecurityHeaders(t, recorder)
}

func TestInternalErrorDoesNotLeakDetails(t *testing.T) {
	internal := errors.New("dial 10.0.0.5:443 fallo")
	fake := &fakeInspector{err: internal}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, "application/json")

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusInternalServerError)
	}
	body := recorder.Body.String()
	assertBody(t, recorder, `{"error":"internal_error"}`)
	assertNoLeak(t, body, "10.0.0.5", "dial", "443", "fallo", "internal_error: ")
	assertSecurityHeaders(t, recorder)
}

func TestOversizedBodyRejected(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	body := `{"url":"` + strings.Repeat("a", 4990) + `"}`
	if len(body) != 5000 {
		t.Fatalf("longitud del cuerpo = %d, se esperaba 5000", len(body))
	}

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", body, "application/json")

	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusRequestEntityTooLarge)
	}
	assertBody(t, recorder, `{"error":"payload_too_large"}`)
	assertSecurityHeaders(t, recorder)
	if fake.calls != 0 {
		t.Fatalf("calls = %d, se esperaba 0", fake.calls)
	}
}

func TestBodyAtLimitAccepted(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	prefix := `{"url":"https://example.com`
	suffix := `"}`
	body := prefix + strings.Repeat(" ", MaxBodyBytes-len(prefix)-len(suffix)) + suffix
	if len(body) != MaxBodyBytes {
		t.Fatalf("longitud del cuerpo = %d, se esperaba %d", len(body), MaxBodyBytes)
	}

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", body, "application/json")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusOK)
	}
}

func TestURLIsTrimmed(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"   https://example.com  "}`, "application/json")

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusOK)
	}
	if fake.last != "https://example.com" {
		t.Fatalf("last = %q, se esperaba la url recortada", fake.last)
	}
}

func TestErrorBodiesAreStableCodes(t *testing.T) {
	internal := errors.New("GET https://interno.local:8443/ruta fallo: connection refused")

	cases := []struct {
		name        string
		method      string
		body        string
		contentType string
		err         error
		wantStatus  int
		wantBody    string
	}{
		{"metodo", http.MethodGet, "", "", nil, http.StatusMethodNotAllowed, `{"error":"method_not_allowed"}`},
		{"medio", http.MethodPost, `{"url":"https://example.com"}`, "text/plain", nil, http.StatusUnsupportedMediaType, `{"error":"unsupported_media_type"}`},
		{"json", http.MethodPost, `{"url":`, "application/json", nil, http.StatusBadRequest, `{"error":"invalid_request"}`},
		{"campo", http.MethodPost, `{"url":"https://example.com","extra":1}`, "application/json", nil, http.StatusBadRequest, `{"error":"invalid_request"}`},
		{"vacia", http.MethodPost, `{"url":"  "}`, "application/json", nil, http.StatusBadRequest, `{"error":"invalid_url"}`},
		{"url", http.MethodPost, `{"url":"https://example.com"}`, "application/json", app.ErrInvalidURL, http.StatusBadRequest, `{"error":"invalid_url"}`},
		{"bloqueado", http.MethodPost, `{"url":"https://example.com"}`, "application/json", app.ErrBlockedTarget, http.StatusUnprocessableEntity, `{"error":"blocked_target"}`},
		{"timeout", http.MethodPost, `{"url":"https://example.com"}`, "application/json", app.ErrTimeout, http.StatusGatewayTimeout, `{"error":"timeout"}`},
		{"upstream", http.MethodPost, `{"url":"https://example.com"}`, "application/json", app.ErrUpstream, http.StatusBadGateway, `{"error":"upstream_error"}`},
		{"interno", http.MethodPost, `{"url":"https://example.com"}`, "application/json", internal, http.StatusInternalServerError, `{"error":"internal_error"}`},
	}

	for _, testCase := range cases {
		fake := &fakeInspector{err: testCase.err}
		recorder := performRequest(NewHandler(fake), testCase.method, "/api/inspect", testCase.body, testCase.contentType)

		if recorder.Code != testCase.wantStatus {
			t.Fatalf("%s: status = %d, se esperaba %d", testCase.name, recorder.Code, testCase.wantStatus)
		}
		assertBody(t, recorder, testCase.wantBody)
		assertNoLeak(t, recorder.Body.String(),
			"10.0.", "interno.local", "8443", "connection refused", "fallo", "dial",
			"blocked_target: ", "timeout: ", "upstream_error: ", "invalid_url: ",
			"goroutine", "reflect.", "/api/inspect/",
		)
		assertSecurityHeaders(t, recorder)
	}
}

func TestUnknownRouteKeepsSecurityHeaders(t *testing.T) {
	handler := NewHandler(&fakeInspector{report: sampleReport()})

	recorder := performRequest(handler, http.MethodGet, "/api/desconocido", "", "")

	assertSecurityHeaders(t, recorder)
	if recorder.Code == http.StatusOK {
		t.Fatalf("status = %d, no se esperaba exito", recorder.Code)
	}
}

func TestNoCORSHeaders(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, "application/json")

	for _, name := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Methods", "Access-Control-Allow-Headers", "Access-Control-Allow-Credentials"} {
		if got := recorder.Header().Get(name); got != "" {
			t.Fatalf("cabecera CORS inesperada %s = %q", name, got)
		}
	}
	if got := recorder.Header().Values("Access-Control-Allow-Origin"); len(got) != 0 {
		t.Fatalf("cabeceras CORS inesperadas: %v", got)
	}
}

func TestInspectorCalledOncePerRequest(t *testing.T) {
	fake := &fakeInspector{report: sampleReport()}
	handler := NewHandler(fake)

	for i := 0; i < 3; i++ {
		recorder := performRequest(handler, http.MethodPost, "/api/inspect", `{"url":"https://example.com"}`, "application/json")
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, se esperaba %d", recorder.Code, http.StatusOK)
		}
	}
	if fake.calls != 3 {
		t.Fatalf("calls = %d, se esperaba 3", fake.calls)
	}
}
