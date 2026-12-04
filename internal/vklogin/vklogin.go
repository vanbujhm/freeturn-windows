// Пакет vklogin: протокол между приложением и дочерним процессом входа в VK
// (freeturn.exe --vk-login). Дочерний процесс печатает результат одной
// строкой с маркером в stdout; здесь формат, разбор и чистые функции.
package vklogin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	// Marker открывает строку с результатом в stdout дочернего процесса.
	Marker = "FREETURN-VK-LOGIN "
	// Flag запускает режим окна входа.
	Flag = "--vk-login"

	maxOutput = 64 << 10
)

// Result — результат входа. Error заполняется только для сбоев окна.
type Result struct {
	Cookies   string `json:"cookies,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
	Error     string `json:"error,omitempty"` // "webview2_missing"
}

// Cookie — кука из хранилища WebView2.
type Cookie struct{ Name, Value, Domain string }

var (
	ErrCancelled       = errors.New("вход в VK не выполнен")
	ErrWebView2Missing = errors.New("нет WebView2 Runtime")
	errTooBig          = errors.New("вывод окна входа слишком большой")
)

// FormatResult возвращает строку Marker + JSON без перевода строки.
func FormatResult(r Result) string {
	b, _ := json.Marshal(r)
	return Marker + string(b)
}

// ParseOutput берёт последнюю строку с Marker (библиотека WebView2 шумит в
// stdout своими ошибками). Текст ошибок никогда не содержит куки.
func ParseOutput(out []byte) (Result, error) {
	if len(out) > maxOutput {
		return Result{}, errTooBig
	}
	var line []byte
	found := false
	for _, l := range bytes.Split(out, []byte("\n")) {
		l = bytes.TrimRight(l, "\r")
		if bytes.HasPrefix(l, []byte(Marker)) {
			line = l[len(Marker):]
			found = true
		}
	}
	if !found {
		return Result{}, ErrCancelled
	}
	var r Result
	if err := json.Unmarshal(line, &r); err != nil {
		return Result{}, ErrCancelled
	}
	if r.Error == "webview2_missing" {
		return Result{}, ErrWebView2Missing
	}
	if r.Error != "" {
		return Result{}, fmt.Errorf("окно входа в VK: %s", r.Error)
	}
	if r.Cookies == "" {
		return Result{}, ErrCancelled
	}
	return r, nil
}

// NavigationAllowed пускает только https с хостом; about:blank нужен
// пустым окнам WebView2.
func NavigationAllowed(raw string) bool {
	if raw == "about:blank" {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return u.Scheme == "https" && u.Host != ""
}

// LoggedIn: среди кук VK есть живая remixsid.
func LoggedIn(vk []Cookie) bool {
	for _, c := range vk {
		if c.Name == "remixsid" && c.Value != "" && !strings.EqualFold(c.Value, "DELETED") {
			return true
		}
	}
	return false
}

// PickCookies собирает "a=1; b=2": одна кука на имя, приоритет
// login > vk > api, порядок по первому появлению.
func PickCookies(login, vk, api []Cookie) string {
	var order []string
	vals := map[string]string{}
	for _, list := range [][]Cookie{login, vk, api} {
		for _, c := range list {
			if _, ok := vals[c.Name]; !ok {
				order = append(order, c.Name)
				vals[c.Name] = c.Value
			}
		}
	}
	parts := make([]string, len(order))
	for i, n := range order {
		parts[i] = n + "=" + vals[n]
	}
	return strings.Join(parts, "; ")
}

// Коды COREWEBVIEW2_WEB_ERROR_STATUS. Сетевой сбой - от SERVER_UNREACHABLE до
// HOST_NAME_NOT_RESOLVED. UNKNOWN WebView2 отдаёт и на отказ соединения (его может дать
// блокировка WFP), и на ответ HTTP 4xx/5xx; для vk.ru показываем подсказку и в этом случае.
// Отмена навигации (OPERATION_CANCELED, 14), ошибки сертификата и прочее сюда не входят.
const (
	webErrorUnknown             = 0
	webErrorServerUnreachable   = 6
	webErrorHostNameNotResolved = 13
)

// netErrorPage решает, показать ли вместо страницы VK подсказку errorPageHTML: навигация
// на vk.ru или его поддомен не удалась из-за сети.
func netErrorPage(uri string, success bool, status int32) bool {
	if success {
		return false
	}
	network := status >= webErrorServerUnreachable && status <= webErrorHostNameNotResolved
	if !network && status != webErrorUnknown {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "vk.ru" || strings.HasSuffix(h, ".vk.ru")
}

// errorPageHTML - страница окна входа, когда VK не открывается (раздел 7 спеки).
const errorPageHTML = `<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>Вход в VK</title>
<style>
body{font-family:"Segoe UI",sans-serif;margin:0;padding:48px 32px;color:#222;background:#fff}
p{font-size:15px;line-height:1.5;margin:0 0 24px}
button{font:inherit;font-size:15px;padding:8px 24px;border:0;border-radius:8px;background:#0077ff;color:#fff;cursor:pointer}
</style></head><body>
<p>Не удаётся открыть VK. Если FreeTurn подключён или включена блокировка, отключитесь и войдите в VK в настройках FreeTurn</p>
<button onclick="location.href='https://vk.ru/'">Повторить</button>
</body></html>`

// scriptString разбирает результат ExecuteScript для выражения-строки: WebView2 отдаёт его
// как JSON. Не строка - пустой результат.
func scriptString(raw string) string {
	var s string
	if json.Unmarshal([]byte(raw), &s) != nil {
		return ""
	}
	return s
}

// CleanStale удаляет остатки профилей прошлых окон входа (dir\vk-login-*).
func CleanStale(dir string) {
	matches, err := filepath.Glob(filepath.Join(dir, "vk-login-*"))
	if err != nil {
		return
	}
	for _, m := range matches {
		_ = os.RemoveAll(m)
	}
}
