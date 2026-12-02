package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLimiterAllowsBurstThenBlocks(t *testing.T) {
	limiter := NewLimiter(60, 2)

	if !limiter.Allow("1.2.3.4") || !limiter.Allow("1.2.3.4") {
		t.Fatal("la rafaga inicial debe permitirse")
	}

	if limiter.Allow("1.2.3.4") {
		t.Fatal("la tercera peticion debe bloquearse")
	}

	if !limiter.Allow("5.6.7.8") {
		t.Fatal("otra IP debe tener su propio cubo")
	}
}

func TestLimiterRefillsOverTime(t *testing.T) {
	now := time.Unix(1000, 0)
	limiter := NewLimiter(60, 1)
	limiter.now = func() time.Time { return now }

	if !limiter.Allow("ip") {
		t.Fatal("la primera peticion debe permitirse")
	}

	if limiter.Allow("ip") {
		t.Fatal("la segunda peticion debe bloquearse")
	}

	now = now.Add(2 * time.Second)

	if !limiter.Allow("ip") {
		t.Fatal("tras dos segundos debe haber un token disponible")
	}
}

func TestLimiterNilAllowsEverything(t *testing.T) {
	var limiter *Limiter

	if !limiter.Allow("ip") {
		t.Fatal("un limiter nil no debe bloquear")
	}
}

func TestHandlerRateLimitReturns429(t *testing.T) {
	inspector := &fakeInspector{}
	handler := NewHandlerWithLimiter(inspector, NewLimiter(1, 1))

	for i := 0; i < 2; i++ {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/inspect", strings.NewReader(`{"url":"https://example.com"}`))
		request.Header.Set("Content-Type", "application/json")
		request.RemoteAddr = "203.0.113.9:4444"
		handler.ServeHTTP(recorder, request)

		if i == 0 {
			if recorder.Code != http.StatusOK {
				t.Fatalf("primera peticion: status = %d, se esperaba 200", recorder.Code)
			}
			continue
		}

		if recorder.Code != http.StatusTooManyRequests {
			t.Fatalf("segunda peticion: status = %d, se esperaba 429", recorder.Code)
		}

		if got := recorder.Header().Get("Retry-After"); got != "60" {
			t.Fatalf("Retry-After = %q, se esperaba 60", got)
		}

		var body map[string]string
		if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
			t.Fatalf("cuerpo no es JSON: %v", err)
		}

		if body["error"] != "rate_limited" {
			t.Fatalf("error = %q, se esperaba rate_limited", body["error"])
		}
	}

	if inspector.calls != 1 {
		t.Fatalf("el inspector se llamo %d veces, se esperaba 1", inspector.calls)
	}
}

func TestRateLimitedResponseKeepsSecurityHeaders(t *testing.T) {
	handler := NewHandlerWithLimiter(&fakeInspector{}, NewLimiter(1, 1))

	for i := 0; i < 2; i++ {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/api/inspect", strings.NewReader(`{"url":"https://example.com"}`))
		request.Header.Set("Content-Type", "application/json")
		request.RemoteAddr = "198.51.100.7:1234"
		handler.ServeHTTP(recorder, request)

		if i == 1 && recorder.Code != http.StatusTooManyRequests {
			t.Fatalf("status = %d, se esperaba 429", recorder.Code)
		}

		if got := recorder.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("cabecera de seguridad ausente en status %d", recorder.Code)
		}

		if got := recorder.Header().Get("Content-Security-Policy"); got == "" {
			t.Fatalf("CSP ausente en status %d", recorder.Code)
		}
	}
}

func TestClientKeyStripsPort(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "198.51.100.20:5555"

	if got := clientKey(request); got != "198.51.100.20" {
		t.Fatalf("clientKey = %q, se esperaba 198.51.100.20", got)
	}
}

func TestClientKeyWithoutPort(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "198.51.100.21"

	if got := clientKey(request); got != "198.51.100.21" {
		t.Fatalf("clientKey = %q, se esperaba 198.51.100.21", got)
	}
}
