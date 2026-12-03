package vklogin

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormatParseRoundTrip(t *testing.T) {
	r := Result{Cookies: "a=1; b=2", UserAgent: "UA/1.0"}
	got, err := ParseOutput([]byte(FormatResult(r) + "\n"))
	if err != nil || got != r {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestParseOutputNoise(t *testing.T) {
	r := Result{Cookies: "a=1", UserAgent: "UA"}
	out := "[WebView2 Error] x\n" + FormatResult(r) + "\nstack...\n"
	got, err := ParseOutput([]byte(out))
	if err != nil || got != r {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestParseOutputNoMarker(t *testing.T) {
	if _, err := ParseOutput([]byte("[WebView2 Error] x\n")); !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseOutputBrokenJSON(t *testing.T) {
	if _, err := ParseOutput([]byte(Marker + "{\"cookies\":")); !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseOutputTooBig(t *testing.T) {
	out := []byte(FormatResult(Result{Cookies: "secret=" + strings.Repeat("x", maxOutput)}))
	_, err := ParseOutput(out)
	if err == nil || errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "xxx") {
		t.Fatalf("в ошибке есть куки: %v", err)
	}
}

func TestParseOutputWebView2(t *testing.T) {
	out := FormatResult(Result{Error: "webview2_missing"})
	if _, err := ParseOutput([]byte(out)); !errors.Is(err, ErrWebView2Missing) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseOutputEmptyCookies(t *testing.T) {
	if _, err := ParseOutput([]byte(FormatResult(Result{UserAgent: "UA"}))); !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
}

func TestNavigationAllowed(t *testing.T) {
	cases := map[string]bool{
		"https://id.vk.ru/x":  true,
		"https://ok.ru":       true,
		"http://vk.ru":        false,
		"javascript:alert(1)": false,
		"file:///c:/":         false,
		"data:text/html,x":    false,
		"https://":            false,
		"about:blank":         true,
		"":                    false,
	}
	for raw, want := range cases {
		if got := NavigationAllowed(raw); got != want {
			t.Errorf("NavigationAllowed(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestLoggedIn(t *testing.T) {
	cases := []struct {
		name string
		in   []Cookie
		want bool
	}{
		{"нет remixsid", []Cookie{{Name: "a", Value: "1"}}, false},
		{"пустое", []Cookie{{Name: "remixsid", Value: ""}}, false},
		{"DELETED", []Cookie{{Name: "remixsid", Value: "DELETED"}}, false},
		{"deleted", []Cookie{{Name: "remixsid", Value: "deleted"}}, false},
		{"другой регистр имени", []Cookie{{Name: "REMIXSID", Value: "abc"}}, false},
		{"abc", []Cookie{{Name: "remixsid", Value: "abc"}}, true},
	}
	for _, c := range cases {
		if got := LoggedIn(c.in); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPickCookies(t *testing.T) {
	login := []Cookie{{Name: "remixsid", Value: "L"}}
	vk := []Cookie{{Name: "remixsid", Value: "V"}, {Name: "a", Value: "1"}}
	api := []Cookie{{Name: "b", Value: "2"}}
	if got := PickCookies(login, vk, api); got != "remixsid=L; a=1; b=2" {
		t.Fatalf("got %q", got)
	}
}

func TestCleanStale(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"vk-login-1", "vk-login-x", "other"} {
		if err := os.MkdirAll(filepath.Join(dir, n, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	CleanStale(dir)
	for _, n := range []string{"vk-login-1", "vk-login-x"} {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Errorf("%s не удалён", n)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "other")); err != nil {
		t.Errorf("other тронут: %v", err)
	}
}
