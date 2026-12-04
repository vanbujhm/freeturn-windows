package vklogin

import (
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Свой минимальный слой COM для WebView2. pkg/webview2 из go-webview2 v1.0.23 подключить
// нельзя: при инициализации пакета windows.NewCallback падает на обработчике ExecuteScript
// (параметр string), и вся программа завершается паникой. В pkg/edge нет подписки на
// NavigationStarting и NewWindowRequested, а его GetCookies вызывает метод COM с неверной
// сигнатурой. Поэтому edge.Chromium создаёт окружение и контроллер, а остальное вызывается
// здесь по номерам методов в таблицах интерфейсов (порядок из WebView2.idl, тот же, что в
// структурах Vtbl пакетов go-webview2).

// Номера методов в таблицах интерфейсов.
const (
	methodRelease = 2

	// ICoreWebView2.
	methodAddNavigationStarting = 7
	methodExecuteScript         = 29
	methodBrowserProcessID      = 37
	methodAddNewWindowRequested = 44

	// ICoreWebView2Controller.
	methodControllerClose = 24

	// ICoreWebView2CookieManager.
	methodGetCookies = 5

	// ICoreWebView2CookieList.
	methodCookieCount = 3
	methodCookieAt    = 4

	// ICoreWebView2Cookie.
	methodCookieName   = 3
	methodCookieValue  = 4
	methodCookieDomain = 6

	// ICoreWebView2NavigationStartingEventArgs.
	methodStartingURI       = 3
	methodStartingPutCancel = 8

	// ICoreWebView2NewWindowRequestedEventArgs.
	methodNewWindowURI        = 3
	methodNewWindowPutHandled = 6

	// ICoreWebView2NavigationCompletedEventArgs.
	methodCompletedIsSuccess   = 3
	methodCompletedErrorStatus = 4
)

// comObject - объект COM, полученный от WebView2: первым полем указатель на таблицу методов.
// Длина массива только для типа, читаются лишь существующие номера.
type comObject struct {
	vtbl *[128]uintptr
}

// call вызывает метод номер method. uintptrescapes держит переданные указатели живыми и на
// месте до конца вызова.
//
//go:uintptrescapes
func (o *comObject) call(method int, args ...uintptr) uintptr {
	all := make([]uintptr, 0, len(args)+1)
	all = append(all, uintptr(unsafe.Pointer(o)))
	all = append(all, args...)
	hr, _, _ := syscall.SyscallN(o.vtbl[method], all...)
	return hr
}

// release отпускает ссылку на объект.
func (o *comObject) release() {
	if o != nil {
		o.call(methodRelease)
	}
}

// getString читает строковое свойство; память строки освобождается здесь.
func (o *comObject) getString(method int) (string, bool) {
	var p *uint16
	if o.call(method, uintptr(unsafe.Pointer(&p))) != 0 {
		return "", false
	}
	if p == nil {
		return "", true
	}
	s := windows.UTF16PtrToString(p)
	windows.CoTaskMemFree(unsafe.Pointer(p))
	return s, true
}

// getBool читает свойство BOOL.
func (o *comObject) getBool(method int) (bool, bool) {
	var v int32
	if o.call(method, uintptr(unsafe.Pointer(&v))) != 0 {
		return false, false
	}
	return v != 0, true
}

// getInt32 читает свойство-перечисление.
func (o *comObject) getInt32(method int) (int32, bool) {
	var v int32
	if o.call(method, uintptr(unsafe.Pointer(&v))) != 0 {
		return 0, false
	}
	return v, true
}

// putBool пишет свойство BOOL.
func (o *comObject) putBool(method int, v bool) bool {
	var b uintptr
	if v {
		b = 1
	}
	return o.call(method, b) == 0
}

// comHandler - обработчик COM на стороне Go (события и завершения асинхронных вызовов).
// Счётчик ссылок не ведётся: обработчики живут в loginWindow до конца процесса.
type comHandler struct {
	vtbl    *[4]uintptr
	event   func(sender, args *comObject)
	cookies func(hr uintptr, list *comObject)
	script  func(hr uintptr, json *uint16)
}

var (
	callbacksOnce sync.Once
	eventVtbl     [4]uintptr
	cookiesVtbl   [4]uintptr
	scriptVtbl    [4]uintptr

	iidIUnknown = windows.GUID{Data1: 0, Data2: 0, Data3: 0, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
)

// initCallbacks создаёт таблицы методов один раз: число обратных вызовов в процессе ограничено.
func initCallbacks() {
	callbacksOnce.Do(func() {
		qi := windows.NewCallback(func(this *comHandler, iid *windows.GUID, out *unsafe.Pointer) uintptr {
			if out == nil {
				return uintptr(windows.E_POINTER)
			}
			if iid != nil && *iid == iidIUnknown {
				*out = unsafe.Pointer(this)
				return 0
			}
			*out = nil
			return uintptr(windows.E_NOINTERFACE)
		})
		ref := windows.NewCallback(func(*comHandler) uintptr { return 1 })
		event := windows.NewCallback(func(this *comHandler, sender, args *comObject) uintptr {
			if this.event != nil && args != nil {
				this.event(sender, args)
			}
			return 0
		})
		cookies := windows.NewCallback(func(this *comHandler, hr uintptr, list *comObject) uintptr {
			if this.cookies != nil {
				this.cookies(hr, list)
			}
			return 0
		})
		script := windows.NewCallback(func(this *comHandler, hr uintptr, json *uint16) uintptr {
			if this.script != nil {
				this.script(hr, json)
			}
			return 0
		})
		eventVtbl = [4]uintptr{qi, ref, ref, event}
		cookiesVtbl = [4]uintptr{qi, ref, ref, cookies}
		scriptVtbl = [4]uintptr{qi, ref, ref, script}
	})
}

func newEventHandler(fn func(sender, args *comObject)) comHandler {
	return comHandler{vtbl: &eventVtbl, event: fn}
}

func newCookiesHandler(fn func(hr uintptr, list *comObject)) comHandler {
	return comHandler{vtbl: &cookiesVtbl, cookies: fn}
}

func newScriptHandler(fn func(hr uintptr, json *uint16)) comHandler {
	return comHandler{vtbl: &scriptVtbl, script: fn}
}

// readCookies переписывает список куки WebView2 в []Cookie. Список принадлежит вызывающей
// стороне, каждая кука из него отпускается здесь.
func readCookies(list *comObject) []Cookie {
	var n uint32
	if list.call(methodCookieCount, uintptr(unsafe.Pointer(&n))) != 0 {
		return nil
	}
	out := make([]Cookie, 0, n)
	for i := uint32(0); i < n; i++ {
		var c *comObject
		if list.call(methodCookieAt, uintptr(i), uintptr(unsafe.Pointer(&c))) != 0 || c == nil {
			continue
		}
		name, ok1 := c.getString(methodCookieName)
		value, ok2 := c.getString(methodCookieValue)
		domain, _ := c.getString(methodCookieDomain)
		c.release()
		if ok1 && ok2 {
			out = append(out, Cookie{Name: name, Value: value, Domain: domain})
		}
	}
	return out
}
