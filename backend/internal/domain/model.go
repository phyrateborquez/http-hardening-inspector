package domain

type Severity string

const (
	SeverityHigh   Severity = "high"
	SeverityMedium Severity = "medium"
	SeverityLow    Severity = "low"
	SeverityInfo   Severity = "info"
)

type Grade string

const (
	GradeAPlus Grade = "A+"
	GradeA     Grade = "A"
	GradeB     Grade = "B"
	GradeC     Grade = "C"
	GradeD     Grade = "D"
	GradeF     Grade = "F"
)

type Finding struct {
	Header         string   `json:"header"`
	Present        bool     `json:"present"`
	Value          string   `json:"value"`
	Severity       Severity `json:"severity"`
	Score          int      `json:"score"`
	Max            int      `json:"max"`
	Issues         []string `json:"issues"`
	Recommendation string   `json:"recommendation"`
}

type Remediation struct {
	Cloudflare string `json:"cloudflare"`
	Htaccess   string `json:"htaccess"`
}

type Report struct {
	URL         string      `json:"url"`
	FinalURL    string      `json:"finalUrl"`
	Redirects   []string    `json:"redirects"`
	Score       int         `json:"score"`
	Grade       Grade       `json:"grade"`
	Findings    []Finding   `json:"findings"`
	Remediation Remediation `json:"remediation"`
}
