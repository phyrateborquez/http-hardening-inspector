package remediation

import (
	"strings"

	"http-hardening-inspector/backend/internal/domain"
)

type headerSpec struct {
	id    string
	name  string
	value string
}

var specs = []headerSpec{
	{
		id:    "content-security-policy",
		name:  "Content-Security-Policy",
		value: "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests",
	},
	{
		id:    "strict-transport-security",
		name:  "Strict-Transport-Security",
		value: "max-age=31536000; includeSubDomains; preload",
	},
	{
		id:    "permissions-policy",
		name:  "Permissions-Policy",
		value: "camera=(), microphone=(), geolocation=()",
	},
	{
		id:    "x-frame-options",
		name:  "X-Frame-Options",
		value: "DENY",
	},
	{
		id:    "x-content-type-options",
		name:  "X-Content-Type-Options",
		value: "nosniff",
	},
	{
		id:    "referrer-policy",
		name:  "Referrer-Policy",
		value: "strict-origin-when-cross-origin",
	},
}

const cloudflareComment = "# Cloudflare > Rules > Transform Rules > Modify Response Header"

func normalize(header string) string {
	return strings.ToLower(strings.TrimSpace(header))
}

func specFor(header string) headerSpec {
	id := normalize(header)
	for _, s := range specs {
		if s.id == id {
			return s
		}
	}
	return headerSpec{id: id, name: strings.TrimSpace(header)}
}

func missingSpecs(findings []domain.Finding) []headerSpec {
	missing := make([]headerSpec, 0, len(findings))
	for _, f := range findings {
		if f.Present {
			continue
		}
		missing = append(missing, specFor(f.Header))
	}
	return missing
}

func Missing(findings []domain.Finding) []string {
	specsMissing := missingSpecs(findings)
	ids := make([]string, 0, len(specsMissing))
	for _, s := range specsMissing {
		ids = append(ids, s.id)
	}
	return ids
}

func Generate(findings []domain.Finding) domain.Remediation {
	specsMissing := missingSpecs(findings)
	if len(specsMissing) == 0 {
		return domain.Remediation{}
	}

	cloudflare := make([]string, 0, len(specsMissing)+1)
	cloudflare = append(cloudflare, cloudflareComment)

	htaccess := make([]string, 0, len(specsMissing)+2)
	htaccess = append(htaccess, "<IfModule mod_headers.c>")

	for _, s := range specsMissing {
		cloudflare = append(cloudflare, "# Set static header: "+s.name+" = "+s.value)
		htaccess = append(htaccess, "  Header always set "+s.name+" \""+s.value+"\"")
	}

	htaccess = append(htaccess, "</IfModule>")

	return domain.Remediation{
		Cloudflare: strings.Join(cloudflare, "\n"),
		Htaccess:   strings.Join(htaccess, "\n"),
	}
}
