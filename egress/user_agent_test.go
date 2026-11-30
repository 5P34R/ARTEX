package egress

import (
	"net/http"
	"testing"
)

func TestTargetUserAgentDefaultsAndOverride(t *testing.T) {
	t.Setenv("ARTEX_TARGET_USER_AGENT", "")
	if got := TargetUserAgent(); got != BrowserUserAgent {
		t.Fatalf("empty override = %q", got)
	}
	t.Setenv("ARTEX_TARGET_USER_AGENT", "artex-update-check")
	if got := TargetUserAgent(); got != BrowserUserAgent {
		t.Fatalf("platform override = %q", got)
	}
	t.Setenv("ARTEX_TARGET_USER_AGENT", "engagement.test/2")
	if got := TargetUserAgent(); got != "engagement.test/2" {
		t.Fatalf("custom override = %q", got)
	}
	t.Setenv("ARTEX_TARGET_USER_AGENT", "bad\r\nX-Test: value")
	if got := TargetUserAgent(); got != BrowserUserAgent {
		t.Fatalf("control-character override = %q", got)
	}
}

func TestApplyUserAgent(t *testing.T) {
	for _, tc := range []struct{ name, current, override, want string }{
		{name: "empty", override: "", want: BrowserUserAgent},
		{name: "norma", current: "norma/0.4", override: "", want: BrowserUserAgent},
		{name: "go", current: "Go-http-client/1.1", override: "", want: BrowserUserAgent},
		{name: "curl", current: "curl/8.5.0", override: "", want: BrowserUserAgent},
		{name: "artex", current: "ARTEX-Assessment/1.0", override: "", want: BrowserUserAgent},
		{name: "custom", current: "engagement.test/1", override: "", want: "engagement.test/1"},
		{name: "custom override", current: "norma/0.4", override: "engagement.test/2", want: "engagement.test/2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			header := http.Header{}
			if tc.current != "" {
				header.Set("User-Agent", tc.current)
			}
			ApplyUserAgent(header, tc.override)
			if got := header.Get("User-Agent"); got != tc.want {
				t.Fatalf("User-Agent = %q, want %q", got, tc.want)
			}
		})
	}
}
