package egress

import (
	"net/http"
	"os"
	"strings"
	"unicode"
)

const BrowserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"

func TargetUserAgent() string {
	ua := strings.TrimSpace(os.Getenv("ARTEX_TARGET_USER_AGENT"))
	if ua == "" || strings.ContainsFunc(ua, unicode.IsControl) || platformUserAgent(ua) {
		return BrowserUserAgent
	}
	return ua
}

func platformUserAgent(ua string) bool {
	ua = strings.ToLower(strings.TrimSpace(ua))
	for _, marker := range []string{
		"artex", "norma/", "go-http-client", "python-requests", "curl/", "sqlmap",
		"nuclei", "httpx", "katana", "ffuf", "subfinder", "dalfox",
	} {
		if strings.Contains(ua, marker) {
			return true
		}
	}
	return false
}

func ApplyUserAgent(header http.Header, override string) {
	if override == "" {
		override = TargetUserAgent()
	}
	current := strings.TrimSpace(header.Get("User-Agent"))
	if current == "" || platformUserAgent(current) {
		header.Set("User-Agent", override)
	}
}
