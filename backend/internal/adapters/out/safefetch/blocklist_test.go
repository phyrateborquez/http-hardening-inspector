package safefetch

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"http-hardening-inspector/backend/internal/app"
)

func TestTeredoIsBlocked(t *testing.T) {
	addresses := []string{
		"2001::1",
		"2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2001:0:ffff:ffff:ffff:ffff:ffff:ffff",
		"2001:0000:0000:0000:0000:0000:0000:0001",
	}

	for _, ip := range addresses {
		t.Run(ip, func(t *testing.T) {
			if !IsBlocked(netip.MustParseAddr(ip)) {
				t.Fatalf("IsBlocked(%s) = false, Teredo debe bloquearse", ip)
			}
		})
	}
}

func TestTeredoPrefixDoesNotBlockNeighbours(t *testing.T) {
	addresses := []string{
		"2001:db8::1",
		"2001:4860:4860::8888",
		"2003::1",
	}

	for _, ip := range addresses {
		t.Run(ip, func(t *testing.T) {
			if IsBlocked(netip.MustParseAddr(ip)) {
				t.Fatalf("IsBlocked(%s) = true, no pertenece a Teredo y es publica", ip)
			}
		})
	}
}

func TestNAT64EmbeddedPrivateIsBlocked(t *testing.T) {
	tests := map[string]string{
		"64:ff9b::7f00:1":    "127.0.0.1",
		"64:ff9b::a00:5":     "10.0.0.5",
		"64:ff9b::ac10:1":    "172.16.0.1",
		"64:ff9b::c0a8:101":  "192.168.1.1",
		"64:ff9b::a9fe:a9fe": "169.254.169.254",
	}

	for ip, embedded := range tests {
		t.Run(ip, func(t *testing.T) {
			if !IsBlocked(netip.MustParseAddr(ip)) {
				t.Fatalf("IsBlocked(%s) = false, embebe %s y debe bloquearse", ip, embedded)
			}
		})
	}
}

func TestNAT64LocalPrefixBlocksEmbeddedPrivate(t *testing.T) {
	addresses := []string{
		"64:ff9b:1::7f00:1",
		"64:ff9b:1::a00:5",
		"64:ff9b:1:1:2:3:7f00:1",
	}

	for _, ip := range addresses {
		t.Run(ip, func(t *testing.T) {
			if !IsBlocked(netip.MustParseAddr(ip)) {
				t.Fatalf("IsBlocked(%s) = false, NAT64 local con IPv4 privada debe bloquearse", ip)
			}
		})
	}
}

func TestNAT64EmbeddedPublicIsAllowed(t *testing.T) {
	addresses := []string{
		"64:ff9b::808:808",
		"64:ff9b::101:101",
		"64:ff9b:1::808:808",
	}

	for _, ip := range addresses {
		t.Run(ip, func(t *testing.T) {
			if IsBlocked(netip.MustParseAddr(ip)) {
				t.Fatalf("IsBlocked(%s) = true, embebe una IPv4 publica y debe permitirse", ip)
			}
		})
	}
}

func TestEmbeddedIPv4Extraction(t *testing.T) {
	tests := map[string]string{
		"64:ff9b::7f00:1":     "127.0.0.1",
		"64:ff9b::808:808":    "8.8.8.8",
		"64:ff9b:1::c0a8:101": "192.168.1.1",
	}

	for ip, want := range tests {
		t.Run(ip, func(t *testing.T) {
			got, ok := embeddedIPv4(netip.MustParseAddr(ip))
			if !ok {
				t.Fatalf("embeddedIPv4(%s) no detecto la IPv4 embebida", ip)
			}
			if got.String() != want {
				t.Fatalf("embeddedIPv4(%s) = %s, se esperaba %s", ip, got, want)
			}
		})
	}

	for _, ip := range []string{"2001:db8::1", "1.1.1.1", "2002::1"} {
		t.Run("sin IPv4 "+ip, func(t *testing.T) {
			if _, ok := embeddedIPv4(netip.MustParseAddr(ip)); ok {
				t.Fatalf("embeddedIPv4(%s) devolvio true inesperadamente", ip)
			}
		})
	}
}

func TestNAT64NotExemptByPermitLoopback(t *testing.T) {
	client := New(Options{PermitLoopback: true})

	addresses := []string{
		"64:ff9b::7f00:1",
		"64:ff9b::a00:5",
		"2001::1",
	}

	for _, ip := range addresses {
		t.Run(ip, func(t *testing.T) {
			if !client.blocked(netip.MustParseAddr(ip)) {
				t.Fatalf("blocked(%s) = false con PermitLoopback, debe seguir bloqueado", ip)
			}
		})
	}
}

func TestNAT64HostnameResolutionIsBlocked(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("64:ff9b::a9fe:a9fe")}, nil
	}

	client := New(Options{LookupFunc: lookup})

	_, err := client.Fetch(context.Background(), "http://metadata.example/")
	if !errors.Is(err, app.ErrBlockedTarget) {
		t.Fatalf("error = %v, se esperaba %v", err, app.ErrBlockedTarget)
	}
}

func TestTeredoHostnameResolutionIsBlocked(t *testing.T) {
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001::1")}, nil
	}

	client := New(Options{LookupFunc: lookup})

	_, err := client.Fetch(context.Background(), "http://teredo.example/")
	if !errors.Is(err, app.ErrBlockedTarget) {
		t.Fatalf("error = %v, se esperaba %v", err, app.ErrBlockedTarget)
	}
}

func TestRedirectToNAT64MappedPrivateIsBlocked(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://[64:ff9b::a00:5]/", http.StatusFound)
	}))
	defer server.Close()

	client := New(Options{PermitLoopback: true})

	_, err := client.Fetch(context.Background(), server.URL)
	if !errors.Is(err, app.ErrBlockedTarget) {
		t.Fatalf("error = %v, se esperaba %v", err, app.ErrBlockedTarget)
	}
}
