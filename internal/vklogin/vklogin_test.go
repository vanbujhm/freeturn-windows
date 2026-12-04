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

func TestNetErrorPage(t *testing.T) {
	cases := []struct {
		uri    string
		ok     bool
		status int32
		want   bool
	}{
		{"https://vk.ru/", false, 13, true},        // имя не разрешилось
		{"https://vk.ru/", false, 12, true},        // не соединиться
		{"https://vk.ru/", false, 7, true},         // время вышло
		{"https://vk.ru/", false, 6, true},         // сервер недоступен
		{"https://login.vk.ru/x", false, 10, true}, // поддомен
		{"https://VK.RU/", false, 13, true},
		{"https://vk.ru/", true, 0, false},   // загрузилась
		{"https://vk.ru/", false, 14, false}, // отменена
		{"https://vk.ru/", false, 0, true},   // UNKNOWN: отказ WFP или HTTP 4xx/5xx
		{"https://login.vk.ru/", false, 0, true},
		{"https://ok.ru/", false, 0, false},     // UNKNOWN не на VK
		{"https://vk.ru/", false, 15, false},    // REDIRECT_FAILED
		{"https://vk.ru/", false, 16, false},    // UNEXPECTED_ERROR
		{"https://vk.ru/", false, 2, false},     // сертификат
		{"https://ok.ru/", false, 13, false},    // не VK
		{"https://notvk.ru/", false, 13, false}, // похожий хост
		{"https://vk.ru.evil/", false, 13, false},
		{"", false, 13, false},
	}
	for _, c := range cases {
		if got := netErrorPage(c.uri, c.ok, c.status); got != c.want {
			t.Errorf("netErrorPage(%q, %v, %d) = %v, want %v", c.uri, c.ok, c.status, got, c.want)
		}
	}
}

func TestErrorPageHTML(t *testing.T) {
	for _, s := range []string{
		"Не удаётся открыть VK. Если FreeTurn подключён или включена блокировка, отключитесь и войдите в VK в настройках FreeTurn",
		"Повторить",
		"location.href='https://vk.ru/'",
	} {
		if !strings.Contains(errorPageHTML, s) {
			t.Errorf("на странице нет %q", s)
		}
	}
}

func TestScriptString(t *testing.T) {
	cases := map[string]string{
		`"Mozilla/5.0 (Windows NT 10.0)"`: "Mozilla/5.0 (Windows NT 10.0)",
		`"a\"b"`:                          `a"b`,
		`null`:                            "",
		`42`:                              "",
		``:                                "",
	}
	for raw, want := range cases {
		if got := scriptString(raw); got != want {
			t.Errorf("scriptString(%q) = %q, want %q", raw, got, want)
		}
	}
}
