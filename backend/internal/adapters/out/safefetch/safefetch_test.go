package safefetch

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"http-hardening-inspector/backend/internal/app"
)

func failingLookup(t *testing.T) func(ctx context.Context, host string) ([]netip.Addr, error) {
	t.Helper()

	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		t.Errorf("no se esperaba resolucion DNS para %q", host)
		return nil, errors.New("resolucion no esperada")
	}
}

func TestIsBlockedAdditionalRanges(t *testing.T) {
	tests := []string{
		"192.88.99.1",
		"192.88.99.254",
		"2002::1",
		"2002:7f00:1::",
		"2002:c0a8:101::1",
	}

	for _, ip := range tests {
		t.Run(ip, func(t *testing.T) {
			if !IsBlocked(netip.MustParseAddr(ip)) {
				t.Fatalf("IsBlocked(%s) = false, se esperaba true", ip)
			}
		})
	}
}

func TestDefaultOptionsBlockInternalTargets(t *testing.T) {
	urls := []string{
		"http://127.0.0.1/",
		"http://localhost/",
		"http://10.0.0.5/",
		"http://169.254.169.254/",
		"http://192.88.99.1/",
		"http://[2002:7f00:1::]/",
		"http://[::1]/",
	}

	for _, raw := range urls {
		t.Run(raw, func(t *testing.T) {
			client := New(Options{LookupFunc: failingLookup(t)})

			_, err := client.Fetch(context.Background(), raw)
			if !errors.Is(err, app.ErrBlockedTarget) {
				t.Fatalf("error = %v, se esperaba %v", err, app.ErrBlockedTarget)
			}
		})
	}
}

func TestPermitLoopbackDoesNotExemptOtherPrivateRanges(t *testing.T) {
	urls := []string{
		"http://10.0.0.5/",
		"http://172.16.0.1/",
		"http://192.168.1.1/",
		"http://169.254.169.254/",
		"http://192.88.99.1/",
		"http://[2002:7f00:1::]/",
	}

	for _, raw := range urls {
		t.Run(raw, func(t *testing.T) {
			client := New(Options{PermitLoopback: true, LookupFunc: failingLookup(t)})

			_, err := client.Fetch(context.Background(), raw)
			if !errors.Is(err, app.ErrBlockedTarget) {
				t.Fatalf("error = %v, se esperaba %v", err, app.ErrBlockedTarget)
			}
		})
	}
}

func TestPermitLoopbackDisabledByDefault(t *testing.T) {
	if New(Options{}).permitLoopback {
		t.Fatal("PermitLoopback debe estar desactivado por defecto")
	}
}

func TestPermitLoopbackCoversOnlyLoopback(t *testing.T) {
	permitted := []string{"127.0.0.1", "::1", "::ffff:127.0.0.1"}
	for _, ip := range permitted {
		t.Run("permite "+ip, func(t *testing.T) {
			client := New(Options{PermitLoopback: true})
			if !client.permitted(netip.MustParseAddr(ip)) {
				t.Fatalf("permitted(%s) = false, se esperaba true", ip)
			}
		})
	}

	rejected := []string{"10.0.0.5", "172.16.0.1", "192.168.1.1", "169.254.169.254", "192.88.99.1", "2002:7f00:1::"}
	for _, ip := range rejected {
		t.Run("rechaza "+ip, func(t *testing.T) {
			client := New(Options{PermitLoopback: true})
			if client.permitted(netip.MustParseAddr(ip)) {
				t.Fatalf("permitted(%s) = true, se esperaba false", ip)
			}
		})
	}
}

func TestIsBlocked(t *testing.T) {
	tests := []struct {
		ip      string
		blocked bool
	}{
		{ip: "127.0.0.1", blocked: true},
		{ip: "10.0.0.1", blocked: true},
		{ip: "172.16.0.1", blocked: true},
		{ip: "192.168.1.1", blocked: true},
		{ip: "169.254.169.254", blocked: true},
		{ip: "100.64.0.1", blocked: true},
		{ip: "192.88.99.1", blocked: true},
		{ip: "2002::1", blocked: true},
		{ip: "2002:7f00:1::", blocked: true},
		{ip: "0.0.0.0", blocked: true},
		{ip: "::1", blocked: true},
		{ip: "fe80::1", blocked: true},
		{ip: "fd00::1", blocked: true},
		{ip: "::ffff:127.0.0.1", blocked: true},
		{ip: "1.1.1.1", blocked: false},
		{ip: "8.8.8.8", blocked: false},
		{ip: "2606:4700::1111", blocked: false},
	}

	for _, tc := range tests {
		t.Run(tc.ip, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			if got := IsBlocked(addr); got != tc.blocked {
				t.Fatalf("IsBlocked(%s) = %v, se esperaba %v", tc.ip, got, tc.blocked)
			}
		})
	}
}

func TestFetchInvalidURLs(t *testing.T) {
	tests := []struct {
		name   string
		rawURL string
		want   error
	}{
		{name: "esquema file", rawURL: "file:///etc/passwd", want: app.ErrInvalidURL},
		{name: "esquema gopher", rawURL: "gopher://x", want: app.ErrInvalidURL},
		{name: "credenciales embebidas", rawURL: "https://user:pass@example.com", want: app.ErrInvalidURL},
		{name: "url demasiado larga", rawURL: "http://example.com/" + strings.Repeat("a", maxURLLength), want: app.ErrInvalidURL},
		{name: "sin host", rawURL: "http://", want: app.ErrInvalidURL},
		{name: "ipv4 hexadecimal", rawURL: "http://0x7f000001/", want: app.ErrBlockedTarget},
		{name: "ipv4 decimal", rawURL: "http://2130706433/", want: app.ErrBlockedTarget},
		{name: "ipv4 octal", rawURL: "http://017700000001/", want: app.ErrBlockedTarget},
		{name: "localhost", rawURL: "http://localhost/", want: app.ErrBlockedTarget},
		{name: "subdominio localhost", rawURL: "http://foo.localhost/", want: app.ErrBlockedTarget},
		{name: "ip privada literal", rawURL: "http://10.0.0.5/", want: app.ErrBlockedTarget},
		{name: "puerto no permitido", rawURL: "http://example.com:8080/", want: app.ErrInvalidURL},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := New(Options{LookupFunc: failingLookup(t)})

			_, err := client.Fetch(context.Background(), tc.rawURL)
			if err == nil {
				t.Fatalf("se esperaba error para %q", tc.rawURL)
			}

			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, se esperaba %v", err, tc.want)
			}
		})
	}
}

func TestFetchHostResolvesToPrivateIP(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}

	client := New(Options{LookupFunc: lookup})

	_, err := client.Fetch(context.Background(), "http://internal.example/health")
	if !errors.Is(err, app.ErrBlockedTarget) {
		t.Fatalf("error = %v, se esperaba %v", err, app.ErrBlockedTarget)
	}
}

func TestFetchRebinding(t *testing.T) {
	var calls atomic.Int32

	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}

	client := New(Options{LookupFunc: lookup})

	_, err := client.Fetch(context.Background(), "http://rebind.example/")
	if !errors.Is(err, app.ErrBlockedTarget) {
		t.Fatalf("error = %v, se esperaba %v", err, app.ErrBlockedTarget)
	}

	if got := calls.Load(); got != 2 {
		t.Fatalf("resoluciones = %d, se esperaban 2", got)
	}
}

func TestFetchRedirectToInternalTarget(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer server.Close()

	client := New(Options{PermitLoopback: true})

	_, err := client.Fetch(context.Background(), server.URL)
	if !errors.Is(err, app.ErrBlockedTarget) {
		t.Fatalf("error = %v, se esperaba %v", err, app.ErrBlockedTarget)
	}
}

func TestFetchTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := New(Options{Timeout: 50 * time.Millisecond, PermitLoopback: true})

	_, err := client.Fetch(context.Background(), server.URL)
	if !errors.Is(err, app.ErrTimeout) {
		t.Fatalf("error = %v, se esperaba %v", err, app.ErrTimeout)
	}

	if errors.Is(err, app.ErrUpstream) {
		t.Fatalf("el error %v no debe clasificarse como %v", err, app.ErrUpstream)
	}
}

func TestFetchSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("metodo = %s, se esperaba HEAD", r.Method)
		}
		if got := r.Header.Get("User-Agent"); got != userAgent {
			t.Errorf("User-Agent = %q, se esperaba %q", got, userAgent)
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := New(Options{PermitLoopback: true})

	result, err := client.Fetch(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if result.FinalURL != server.URL {
		t.Fatalf("FinalURL = %q, se esperaba %q", result.FinalURL, server.URL)
	}

	if got := result.Headers["Content-Security-Policy"]; len(got) != 1 || got[0] != "default-src 'none'" {
		t.Fatalf("CSP = %v", got)
	}

	if got := result.Headers["Strict-Transport-Security"]; len(got) != 1 || got[0] != "max-age=63072000; includeSubDomains" {
		t.Fatalf("HSTS = %v", got)
	}

	if len(result.Redirects) != 0 {
		t.Fatalf("Redirects = %v, se esperaba vacio", result.Redirects)
	}
}

func TestFetchRedirectLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/0":
			http.Redirect(w, r, "/1", http.StatusFound)
		case "/1":
			http.Redirect(w, r, "/2", http.StatusFound)
		case "/2":
			http.Redirect(w, r, "/3", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()

	client := New(Options{MaxRedirects: 2, PermitLoopback: true})

	_, err := client.Fetch(context.Background(), server.URL+"/0")
	if err == nil {
		t.Fatal("se esperaba error por limite de redirecciones")
	}

	if !errors.Is(err, app.ErrInvalidURL) {
		t.Fatalf("error = %v, se esperaba %v", err, app.ErrInvalidURL)
	}
}

func TestFetchConcurrentRedirectIsolation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirigido" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := New(Options{PermitLoopback: true})

	const workers = 4

	var wg sync.WaitGroup

	errs := make(chan string, workers*3)

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < 3; j++ {
				direct, err := client.Fetch(context.Background(), server.URL+"/final")
				if err != nil {
					errs <- err.Error()
					return
				}

				if len(direct.Redirects) != 0 {
					errs <- "una peticion directa no debe acumular redirecciones"
					return
				}

				redirected, err := client.Fetch(context.Background(), server.URL+"/redirigido")
				if err != nil {
					errs <- err.Error()
					return
				}

				if len(redirected.Redirects) != 1 {
					errs <- "una redireccion debe acumular exactamente una URL"
					return
				}

				if redirected.FinalURL != server.URL+"/final" {
					errs <- "FinalURL inesperado tras redireccion"
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errs)

	for msg := range errs {
		t.Fatalf("fallo concurrente: %s", msg)
	}
}

func TestRootCAsTrustsLocalTLSServer(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Prueba", "tls")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	if _, err := New(Options{PermitLoopback: true}).Fetch(context.Background(), server.URL); err == nil {
		t.Fatal("sin RootCAs se esperaba un error de verificacion TLS")
	}

	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())

	result, err := New(Options{PermitLoopback: true, RootCAs: pool}).Fetch(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("error inesperado con RootCAs: %v", err)
	}

	if got := http.Header(result.Headers).Get("X-Prueba"); got != "tls" {
		t.Fatalf("X-Prueba = %q, se esperaba %q", got, "tls")
	}
}

func TestFetchGetRetryOnMethodNotAllowed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("X-Metodo", r.Method)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client := New(Options{PermitLoopback: true})

	result, err := client.Fetch(context.Background(), server.URL)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	if got := http.Header(result.Headers).Get("X-Metodo"); got != http.MethodGet {
		t.Fatalf("X-Metodo = %q, se esperaba %q", got, http.MethodGet)
	}
}
