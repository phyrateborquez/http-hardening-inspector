package safefetch

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"http-hardening-inspector/backend/internal/app"
)

const maxURLLength = 2048

var allowedSchemes = map[string]struct{}{
	"http":  {},
	"https": {},
}

var allowedPorts = map[string]struct{}{
	"80":  {},
	"443": {},
}

func (c *Client) permitted(addr netip.Addr) bool {
	if !c.permitLoopback {
		return false
	}

	return addr.Unmap().IsLoopback()
}

func (c *Client) blocked(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}

	if c.permitted(addr) {
		return false
	}

	return IsBlocked(addr)
}

func (c *Client) validateURL(raw string) (*url.URL, error) {
	if raw == "" || len(raw) > maxURLLength {
		return nil, fmt.Errorf("%w: longitud de URL no permitida", app.ErrInvalidURL)
	}

	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: URL no analizable", app.ErrInvalidURL)
	}

	scheme := strings.ToLower(parsed.Scheme)
	if _, ok := allowedSchemes[scheme]; !ok {
		return nil, fmt.Errorf("%w: esquema no permitido", app.ErrInvalidURL)
	}

	if parsed.User != nil {
		return nil, fmt.Errorf("%w: credenciales embebidas no permitidas", app.ErrInvalidURL)
	}

	host := parsed.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: host vacio", app.ErrInvalidURL)
	}

	if strings.ContainsAny(host, " \t\r\n\\") {
		return nil, fmt.Errorf("%w: host con caracteres no permitidos", app.ErrInvalidURL)
	}

	if err := c.validatePort(parsed); err != nil {
		return nil, err
	}

	if err := c.validateHost(host); err != nil {
		return nil, err
	}

	return parsed, nil
}

func (c *Client) validatePort(parsed *url.URL) error {
	port := parsed.Port()
	if port == "" {
		return nil
	}

	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("%w: puerto no numerico", app.ErrInvalidURL)
	}

	if _, ok := allowedPorts[port]; ok {
		return nil
	}

	if c.exemptHost(parsed.Hostname()) {
		return nil
	}

	return fmt.Errorf("%w: puerto no permitido", app.ErrInvalidURL)
}

func (c *Client) exemptHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}

	return c.permitted(addr)
}

func (c *Client) validateHost(host string) error {
	lowered := strings.TrimSuffix(strings.ToLower(host), ".")

	if lowered == "localhost" || strings.HasSuffix(lowered, ".localhost") {
		return fmt.Errorf("%w: host local no permitido", app.ErrBlockedTarget)
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		if c.blocked(addr) {
			return fmt.Errorf("%w: direccion IP no permitida", app.ErrBlockedTarget)
		}
		return nil
	}

	if _, ok := parseLegacyIPv4(host); ok {
		return fmt.Errorf("%w: IPv4 en formato no canonico no permitida", app.ErrBlockedTarget)
	}

	return nil
}

func parseLegacyIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Addr{}, false
	}

	values := make([]uint64, len(parts))
	for i, part := range parts {
		value, ok := parseLegacyNumber(part)
		if !ok {
			return netip.Addr{}, false
		}
		values[i] = value
	}

	var total uint64

	switch len(values) {
	case 1:
		if values[0] > 0xffffffff {
			return netip.Addr{}, false
		}
		total = values[0]
	case 2:
		if values[0] > 0xff || values[1] > 0xffffff {
			return netip.Addr{}, false
		}
		total = values[0]<<24 | values[1]
	case 3:
		if values[0] > 0xff || values[1] > 0xff || values[2] > 0xffff {
			return netip.Addr{}, false
		}
		total = values[0]<<24 | values[1]<<16 | values[2]
	default:
		for _, value := range values {
			if value > 0xff {
				return netip.Addr{}, false
			}
		}
		total = values[0]<<24 | values[1]<<16 | values[2]<<8 | values[3]
	}

	return netip.AddrFrom4([4]byte{byte(total >> 24), byte(total >> 16), byte(total >> 8), byte(total)}), true
}

func parseLegacyNumber(part string) (uint64, bool) {
	if part == "" {
		return 0, false
	}

	base := 10
	digits := part

	if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") {
		base = 16
		digits = part[2:]
		if digits == "" {
			return 0, false
		}
	} else if len(part) > 1 && part[0] == '0' {
		base = 8
		digits = part[1:]
	}

	value, err := strconv.ParseUint(digits, base, 32)
	if err != nil {
		return 0, false
	}

	return value, true
}
