package vklogin

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/edge"
	"github.com/wailsapp/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

// Окно входа: заголовок, размер и стартовая страница из раздела 7 спеки.
const (
	windowTitle = "Вход в VK"
	windowClass = "FreeTurnVKLogin"
	startURL    = "https://vk.ru/"

	windowWidth, windowHeight = 480, 720
	minWidth, minHeight       = 360, 560

	// WebView2 держит файлы профиля, пока не выйдет его процесс браузера, и ещё немного
	// после этого.
	browserExitTimeout = 5 * time.Second
	removeTries        = 3
	removeDelay        = 300 * time.Millisecond

	// uaTimeout - сколько ждать navigator.userAgent, потом результат печатается без него.
	uaTimeout = 5 * time.Second
	uaTimerID = 1

	// Номер группы значков в ресурсах freeturn.exe (wails generate syso).
	appIconID = 3
)

// cookieURLs - адреса, у которых забираются куки, в порядке приоритета для PickCookies.
var cookieURLs = [3]string{"https://login.vk.ru/", "https://vk.ru/", "https://api.vk.ru/"}

// Main - режим окна входа (freeturn.exe --vk-login). Результат печатается в stdout строкой
// FormatResult; возвращается код выхода процесса: 0 - строка напечатана, 1 - окно закрыто
// без входа или не открылось.
func Main() int {
	// Окно, WebView2 и все его обратные вызовы живут в одном потоке STA с циклом сообщений.
	// Поток main уже закреплён и COM в нём уже поднят в init пакета edge.
	runtime.LockOSThread()

	base, err := baseDir()
	if err != nil {
		warn(err)
		return 1
	}
	CleanStale(base)

	if v, err := webviewloader.GetAvailableCoreWebView2BrowserVersionString(""); err != nil || v == "" {
		printResult(Result{Error: "webview2_missing"})
		return 0
	}

	dir, err := makeDataDir(base)
	if err != nil {
		warn(err)
		return 1
	}
	defer removeDir(dir)
	return runWindow(dir)
}

// baseDir - %LOCALAPPDATA%\FreeTurn.
func baseDir() (string, error) {
	local := os.Getenv("LOCALAPPDATA")
	if local == "" {
		return "", errors.New("не задана папка LOCALAPPDATA")
	}
	return filepath.Join(local, "FreeTurn"), nil
}

// makeDataDir создаёт папку профиля WebView2 vk-login-<16 hex>.
func makeDataDir(base string) (string, error) {
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(base, "vk-login-"+hex.EncodeToString(b[:]))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// removeDir удаляет папку профиля; что не удалилось, уберёт CleanStale при следующем входе.
func removeDir(dir string) {
	for i := 0; i < removeTries; i++ {
		if os.RemoveAll(dir) == nil {
			return
		}
		time.Sleep(removeDelay)
	}
}

// printResult печатает строку результата. Перевод строки перед ней на случай, если
// go-webview2 до этого напечатал что-то без него.
func printResult(r Result) {
	fmt.Fprint(os.Stdout, "\n"+FormatResult(r)+"\n")
}

// warn пишет сбой окна в stderr. Родитель stderr не читает; куки сюда не попадают никогда.
func warn(err error) {
	fmt.Fprintln(os.Stderr, "vk-login:", err)
}

// loginWindow - состояние окна. Всё трогается только из потока окна.
type loginWindow struct {
	hwnd     uintptr
	chromium *edge.Chromium
	webview  *comObject     // ICoreWebView2
	cookies  *comObject     // ICoreWebView2CookieManager
	browser  windows.Handle // процесс браузера WebView2, ждём его выхода перед удалением папки
	embedded bool

	navStarting, newWindow, gotCookies, gotUA comHandler

	lastURI   string // адрес последней разрешённой навигации
	localPage bool   // ждём навигацию на свою страницу ошибки (NavigateToString)

	collecting bool // идёт чтение куки трёх адресов
	again      bool // за время чтения завершилась ещё одна навигация
	step       int
	jars       [3][]Cookie

	loggedIn   bool   // вход есть, ждём navigator.userAgent
	cookieLine string // куки для результата, пока ждём userAgent
	done       bool   // результат напечатан
}

// win - окно процесса; wndProc достаёт его отсюда.
var win *loginWindow

func runWindow(dir string) int {
	initCallbacks()
	w := &loginWindow{}
	win = w
	w.navStarting = newEventHandler(w.navigationStarting)
	w.newWindow = newEventHandler(w.newWindowRequested)
	w.gotCookies = newCookiesHandler(w.cookiesCompleted)
	w.gotUA = newScriptHandler(w.userAgentCompleted)

	hwnd, err := createWindow()
	if err != nil {
		warn(err)
		return 1
	}
	w.hwnd = hwnd

	c := edge.NewChromium()
	w.chromium = c
	c.DataPath = dir
	// Без своего обработчика edge печатает ошибку в stdout. После него edge всё равно
	// завершает процесс с кодом 1 (кроме сбоя создания окружения); строки результата при
	// этом нет, для родителя это «входа не было».
	c.SetErrorCallback(func(err error) {
		warn(fmt.Errorf("WebView2: %w", err))
		w.close()
	})
	c.SetGlobalPermission(edge.CoreWebView2PermissionStateDeny)
	c.NavigationCompletedCallback = w.navigationCompleted
	if !embed(c, hwnd) {
		return 1
	}
	w.embedded = true
	c.Resize()
	_ = c.PutIsPasswordAutosaveEnabled(false)
	_ = c.PutIsGeneralAutofillEnabled(false)

	defer w.shutdown()
	if err := w.subscribe(); err != nil {
		warn(err)
		return 1
	}
	c.Navigate(startURL)
	c.Focus()

	messageLoop()
	if w.done {
		return 0
	}
	return 1
}

// embed создаёт WebView2 в окне. Если окно закрыли раньше, чем WebView2 поднялся, edge
// выходит из своего цикла сообщений и падает на пустом указателе; это значит «закрыто».
func embed(c *edge.Chromium, hwnd uintptr) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			ok = false
		}
	}()
	return c.Embed(hwnd)
}

// subscribe берёт ICoreWebView2 и менеджер куки и подписывается на навигацию и новые окна.
func (w *loginWindow) subscribe() error {
	wv, err := w.chromium.GetController().GetCoreWebView2()
	if err != nil {
		return fmt.Errorf("ICoreWebView2: %w", err)
	}
	w.webview = (*comObject)(unsafe.Pointer(wv))
	cm, err := w.chromium.GetCookieManager()
	if err != nil {
		return fmt.Errorf("менеджер куки: %w", err)
	}
	w.cookies = (*comObject)(unsafe.Pointer(cm))
	// Процесс браузера берётся сейчас: после закрытия окна WebView2 его уже не назовёт.
	var pid uint32
	if w.webview.call(methodBrowserProcessID, uintptr(unsafe.Pointer(&pid))) == 0 && pid != 0 {
		w.browser, _ = windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	}

	var token int64
	if hr := w.webview.call(methodAddNavigationStarting,
		uintptr(unsafe.Pointer(&w.navStarting)), uintptr(unsafe.Pointer(&token))); hr != 0 {
		return fmt.Errorf("подписка на NavigationStarting: %w", windows.Errno(hr))
	}
	if hr := w.webview.call(methodAddNewWindowRequested,
		uintptr(unsafe.Pointer(&w.newWindow)), uintptr(unsafe.Pointer(&token))); hr != 0 {
		return fmt.Errorf("подписка на NewWindowRequested: %w", windows.Errno(hr))
	}
	return nil
}

// shutdown закрывает WebView2 и ждёт выхода его процесса браузера: пока тот жив, файлы
// профиля заняты и папку не удалить.
func (w *loginWindow) shutdown() {
	if ctrl := w.chromium.GetController(); ctrl != nil {
		(*comObject)(unsafe.Pointer(ctrl)).call(methodControllerClose)
	}
	w.cookies.release()
	w.webview.release()
	if env := w.chromium.Environment(); env != nil {
		(*comObject)(unsafe.Pointer(env)).release()
	}
	if w.browser != 0 {
		_, _ = windows.WaitForSingleObject(w.browser, uint32(browserExitTimeout/time.Millisecond))
		_ = windows.CloseHandle(w.browser)
	}
}

// close закрывает окно; цикл сообщений завершится на WM_DESTROY.
func (w *loginWindow) close() {
	procPostMessageW.Call(w.hwnd, wmClose, 0, 0)
}

// navigationStarting пускает только разрешённые адреса.
func (w *loginWindow) navigationStarting(_, args *comObject) {
	uri, _ := args.getString(methodStartingURI)
	if w.localPage && !strings.HasPrefix(uri, "https:") && !strings.HasPrefix(uri, "http:") {
		// Своя страница ошибки из NavigateToString.
		w.localPage = false
		return
	}
	if !NavigationAllowed(uri) {
		args.putBool(methodStartingPutCancel, true)
		return
	}
	w.lastURI = uri
}

// newWindowRequested открывает window.open в этом же окне по тем же правилам.
func (w *loginWindow) newWindowRequested(_, args *comObject) {
	uri, _ := args.getString(methodNewWindowURI)
	args.putBool(methodNewWindowPutHandled, true)
	if uri != "about:blank" && NavigationAllowed(uri) {
		w.chromium.Navigate(uri)
	}
}

// navigationCompleted показывает подсказку при ошибке сети на vk.ru, иначе проверяет куки.
func (w *loginWindow) navigationCompleted(_ *edge.ICoreWebView2, raw *edge.ICoreWebView2NavigationCompletedEventArgs) {
	if w.loggedIn || w.done || raw == nil {
		return
	}
	args := (*comObject)(unsafe.Pointer(raw))
	success, _ := args.getBool(methodCompletedIsSuccess)
	status, _ := args.getInt32(methodCompletedErrorStatus)
	if netErrorPage(w.lastURI, success, status) {
		w.localPage = true
		w.chromium.NavigateToString(errorPageHTML)
		return
	}
	if success {
		w.collect()
	}
}

// collect читает куки трёх адресов по очереди (вызовы асинхронные).
func (w *loginWindow) collect() {
	if w.collecting {
		w.again = true
		return
	}
	w.collecting = true
	w.step = 0
	w.requestCookies()
}

func (w *loginWindow) requestCookies() {
	uri, _ := windows.UTF16PtrFromString(cookieURLs[w.step])
	if hr := w.cookies.call(methodGetCookies,
		uintptr(unsafe.Pointer(uri)), uintptr(unsafe.Pointer(&w.gotCookies))); hr != 0 {
		w.collecting = false
		w.jars = [3][]Cookie{}
	}
}

func (w *loginWindow) cookiesCompleted(hr uintptr, list *comObject) {
	if int32(hr) == 0 && list != nil {
		w.jars[w.step] = readCookies(list)
	} else {
		w.jars[w.step] = nil
	}
	if w.step++; w.step < len(cookieURLs) {
		w.requestCookies()
		return
	}
	w.collecting = false
	if !w.loggedIn && !w.done && LoggedIn(w.jars[1]) {
		w.loggedIn = true
		w.cookieLine = PickCookies(w.jars[0], w.jars[1], w.jars[2])
		w.jars = [3][]Cookie{}
		w.requestUserAgent()
		return
	}
	w.jars = [3][]Cookie{}
	if w.again && !w.loggedIn && !w.done {
		w.again = false
		w.collect()
	}
}

// requestUserAgent спрашивает navigator.userAgent; таймер не даёт зависнуть без ответа.
func (w *loginWindow) requestUserAgent() {
	procSetTimer.Call(w.hwnd, uaTimerID, uintptr(uaTimeout/time.Millisecond), 0)
	script, _ := windows.UTF16PtrFromString("navigator.userAgent")
	if hr := w.webview.call(methodExecuteScript,
		uintptr(unsafe.Pointer(script)), uintptr(unsafe.Pointer(&w.gotUA))); hr != 0 {
		w.finish("")
	}
}

func (w *loginWindow) userAgentCompleted(hr uintptr, json *uint16) {
	ua := ""
	if int32(hr) == 0 && json != nil {
		ua = scriptString(windows.UTF16PtrToString(json))
	}
	w.finish(ua)
}

// finish печатает результат один раз и закрывает окно.
func (w *loginWindow) finish(ua string) {
	if w.done {
		return
	}
	procKillTimer.Call(w.hwnd, uaTimerID)
	w.done = true
	printResult(Result{Cookies: w.cookieLine, UserAgent: ua})
	w.cookieLine = ""
	w.close()
}
