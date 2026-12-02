package headers

import (
	"strconv"
	"strings"
)

func headerValue(values []string) (string, bool) {
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value != "" {
			return value, true
		}
	}
	return "", false
}

func parseDirectives(value string) map[string][]string {
	directives := make(map[string][]string)
	for _, part := range strings.Split(value, ";") {
		fields := strings.Fields(part)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		directives[name] = append(directives[name], fields[1:]...)
	}
	return directives
}

func parseMaxAge(value string) (seconds int, found bool, valid bool) {
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		name, raw, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		if strings.ToLower(strings.TrimSpace(name)) != "max-age" {
			continue
		}
		parsed, err := strconv.Atoi(stripQuotes(strings.TrimSpace(raw)))
		if err != nil {
			return 0, true, false
		}
		return parsed, true, true
	}
	return 0, false, false
}

func hasDirectiveToken(value string, token string) bool {
	token = strings.ToLower(token)
	for _, part := range strings.Split(value, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.ToLower(part) == token {
			return true
		}
		name, _, ok := strings.Cut(part, "=")
		if ok && strings.ToLower(strings.TrimSpace(name)) == token {
			return true
		}
	}
	return false
}

func stripQuotes(value string) string {
	if len(value) >= 2 {
		first := value[0]
		last := value[len(value)-1]
		if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
			return value[1 : len(value)-1]
		}
	}
	return value
}

func clampScore(score int, max int) int {
	if score < 0 {
		return 0
	}
	if score > max {
		return max
	}
	return score
}

func lastListToken(value string) string {
	parts := strings.Split(value, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		token := strings.TrimSpace(parts[i])
		if token != "" {
			return strings.ToLower(token)
		}
	}
	return ""
}
