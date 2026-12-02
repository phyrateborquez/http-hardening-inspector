package safefetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"syscall"
	"time"

	"http-hardening-inspector/backend/internal/app"
)

const (
	defaultTimeout         = 5 * time.Second
	defaultMaxRedirects    = 5
	dialTimeout            = 3 * time.Second
	tlsHandshakeTimeout    = 3 * time.Second
	responseHeaderTimeout  = 4 * time.Second
	maxResponseHeaderBytes = 32 * 1024
	userAgent              = "http-hardening-inspector/1.0"
)

type Options struct {
	Timeout        time.Duration
	MaxRedirects   int
	Resolver       *net.Resolver
	PermitLoopback bool
	LookupFunc     func(ctx context.Context, host string) ([]netip.Addr, error)
	// RootCAs añade autoridades de confianza para pruebas con servidores TLS
	// locales. Nunca desactiva la verificacion de certificados.
	RootCAs *x509.CertPool
}

type Client struct {
	timeout        time.Duration
	maxRedirects   int
	resolver       *net.Resolver
	permitLoopback bool
	lookupFunc     func(ctx context.Context, host string) ([]netip.Addr, error)
	dialer         *net.Dialer
	httpClient     *http.Client
}

var _ app.HeaderFetcher = (*Client)(nil)

func New(opts Options) *Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	maxRedirects := opts.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}

	resolver := opts.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}

	client := &Client{
		timeout:        timeout,
		maxRedirects:   maxRedirects,
		resolver:       resolver,
		permitLoopback: opts.PermitLoopback,
		lookupFunc:     opts.LookupFunc,
	}

	client.dialer = &net.Dialer{
		Timeout:  dialTimeout,
		Resolver: resolver,
		Control:  client.control,
	}

	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            client.dialContext,
		TLSHandshakeTimeout:    tlsHandshakeTimeout,
		ResponseHeaderTimeout:  responseHeaderTimeout,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
		DisableKeepAlives:      true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    opts.RootCAs,
		},
	}

	client.httpClient = &http.Client{
		Transport: transport,
		Timeout:   timeout,
		Jar:       nil,
	}

	return client
}

type redirectLog struct {
	max  int
	urls []string
}

func (r *redirectLog) add(u string) {
	r.urls = append(r.urls, u)
}

func (r *redirectLog) reset() {
	r.urls = nil
}

func (r *redirectLog) list() []string {
	if len(r.urls) == 0 {
		return nil
	}

	out := make([]string, len(r.urls))
	copy(out, r.urls)
	return out
}

func (c *Client) Fetch(ctx context.Context, rawURL string) (app.FetchResult, error) {
	target, err := c.validateURL(rawURL)
	if err != nil {
		return app.FetchResult{}, err
	}

	if err := c.checkResolution(ctx, target.Hostname()); err != nil {
		return app.FetchResult{}, err
	}

	log := &redirectLog{max: c.maxRedirects}

	client := *c.httpClient
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > log.max {
			return fmt.Errorf("%w: se supero el maximo de redirecciones", app.ErrInvalidURL)
		}

		next, err := c.validateURL(req.URL.String())
		if err != nil {
			return err
		}

		log.add(next.String())
		return nil
	}

	resp, err := c.perform(ctx, &client, target, log)
	if err != nil {
		return app.FetchResult{}, classifyError(err)
	}
	defer resp.Body.Close()

	return app.FetchResult{
		FinalURL:  resp.Request.URL.String(),
		Redirects: log.list(),
		Headers:   resp.Header,
	}, nil
}

func (c *Client) perform(ctx context.Context, client *http.Client, target *url.URL, log *redirectLog) (*http.Response, error) {
	resp, err := c.send(ctx, client, http.MethodHead, target)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotImplemented {
		return resp, nil
	}

	resp.Body.Close()
	log.reset()

	return c.send(ctx, client, http.MethodGet, target)
}

func (c *Client) send(ctx context.Context, client *http.Client, method string, target *url.URL) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: peticion no construible", app.ErrInvalidURL)
	}

	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")

	return client.Do(req)
}

func (c *Client) checkResolution(ctx context.Context, host string) error {
	if addr, err := netip.ParseAddr(host); err == nil {
		if c.blocked(addr) {
			return fmt.Errorf("%w: direccion literal no permitida", app.ErrBlockedTarget)
		}
		return nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	addrs, err := c.lookup(lookupCtx, host)
	if err != nil {
		return fmt.Errorf("%w: no se pudo resolver el host", app.ErrUpstream)
	}

	if len(addrs) == 0 {
		return fmt.Errorf("%w: el host no devolvio direcciones", app.ErrUpstream)
	}

	for _, addr := range addrs {
		if c.blocked(addr) {
			return fmt.Errorf("%w: el host resuelve a una direccion no permitida", app.ErrBlockedTarget)
		}
	}

	return nil
}

func (c *Client) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if c.lookupFunc != nil {
		return c.lookupFunc(ctx, host)
	}

	return c.resolver.LookupNetIP(ctx, "ip", host)
}

func (c *Client) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if c.lookupFunc == nil {
		return c.dialer.DialContext(ctx, network, address)
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return c.dialer.DialContext(ctx, network, address)
	}

	if _, err := netip.ParseAddr(host); err == nil {
		return c.dialer.DialContext(ctx, network, address)
	}

	addrs, err := c.lookupFunc(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("%w: no se pudo resolver el host durante la conexion", app.ErrUpstream)
	}

	var lastErr error

	for _, addr := range addrs {
		conn, dialErr := c.dialer.DialContext(ctx, network, net.JoinHostPort(addr.Unmap().String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("%w: el host no devolvio direcciones", app.ErrUpstream)
	}

	return nil, lastErr
}

func (c *Client) control(network, address string, conn syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: direccion de conexion no analizable", app.ErrBlockedTarget)
	}

	if c.blocked(addrPort.Addr()) {
		return fmt.Errorf("%w: conexion a destino no permitido", app.ErrBlockedTarget)
	}

	return nil
}

func classifyError(err error) error {
	if err == nil {
		return nil
	}

	if errors.Is(err, app.ErrBlockedTarget) {
		return fmt.Errorf("%w: destino bloqueado", app.ErrBlockedTarget)
	}

	if errors.Is(err, app.ErrInvalidURL) {
		return fmt.Errorf("%w: URL no permitida", app.ErrInvalidURL)
	}

	if errors.Is(err, app.ErrTimeout) {
		return fmt.Errorf("%w: tiempo de espera agotado", app.ErrTimeout)
	}

	if errors.Is(err, app.ErrUpstream) {
		return fmt.Errorf("%w: fallo al contactar el destino", app.ErrUpstream)
	}

	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return fmt.Errorf("%w: tiempo de espera agotado", app.ErrTimeout)
	}

	return fmt.Errorf("%w: fallo de red al contactar el destino", app.ErrUpstream)
}
