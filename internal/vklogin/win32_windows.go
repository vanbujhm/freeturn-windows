package vklogin

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Окно Win32 для WebView2: регистрация класса, оконная процедура и цикл сообщений.

var (
	user32                   = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW     = user32.NewProc("RegisterClassExW")
	procCreateWindowExW      = user32.NewProc("CreateWindowExW")
	procDefWindowProcW       = user32.NewProc("DefWindowProcW")
	procShowWindow           = user32.NewProc("ShowWindow")
	procUpdateWindow         = user32.NewProc("UpdateWindow")
	procSetForegroundWindow  = user32.NewProc("SetForegroundWindow")
	procSetWindowPos         = user32.NewProc("SetWindowPos")
	procGetMessageW          = user32.NewProc("GetMessageW")
	procTranslateMessage     = user32.NewProc("TranslateMessage")
	procDispatchMessageW     = user32.NewProc("DispatchMessageW")
	procPostMessageW         = user32.NewProc("PostMessageW")
	procPostQuitMessage      = user32.NewProc("PostQuitMessage")
	procLoadIconW            = user32.NewProc("LoadIconW")
	procLoadCursorW          = user32.NewProc("LoadCursorW")
	procSetTimer             = user32.NewProc("SetTimer")
	procKillTimer            = user32.NewProc("KillTimer")
	procSystemParametersInfo = user32.NewProc("SystemParametersInfoW")
	procGetDpiForSystem      = user32.NewProc("GetDpiForSystem")
	procGetDpiForWindow      = user32.NewProc("GetDpiForWindow")
)

const (
	wmDestroy       = 0x0002
	wmMove          = 0x0003
	wmSize          = 0x0005
	wmActivate      = 0x0006
	wmClose         = 0x0010
	wmGetMinMaxInfo = 0x0024
	wmTimer         = 0x0113
	wmDpiChanged    = 0x02E0

	wsOverlappedWindow = 0x00CF0000
	csHRedraw          = 0x0002
	csVRedraw          = 0x0001
	colorWindow        = 5
	idcArrow           = 32512
	swShowNormal       = 1
	swpNoZOrder        = 0x0004
	swpNoActivate      = 0x0010
	spiGetWorkArea     = 0x0030
	defaultDPI         = 96
)

type wndClassEx struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	ClsExtra   int32
	WndExtra   int32
	Instance   windows.Handle
	Icon       uintptr
	Cursor     uintptr
	Background uintptr
	MenuName   *uint16
	ClassName  *uint16
	IconSm     uintptr
}

type point struct{ X, Y int32 }

type rect struct{ Left, Top, Right, Bottom int32 }

type minMaxInfo struct {
	Reserved, MaxSize, MaxPosition, MinTrackSize, MaxTrackSize point
}

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
	Private uint32
}

// scale переводит размер из точек при 96 DPI в пиксели: окно с осведомлённостью о DPI
// (манифест freeturn.exe) иначе выйдет мелким на экранах с масштабом.
func scale(v int32, dpi uint32) int32 {
	return int32(int64(v) * int64(dpi) / defaultDPI)
}

func systemDPI() uint32 {
	if procGetDpiForSystem.Find() != nil {
		return defaultDPI
	}
	r, _, _ := procGetDpiForSystem.Call()
	if r == 0 {
		return defaultDPI
	}
	return uint32(r)
}

func windowDPI(hwnd uintptr) uint32 {
	if procGetDpiForWindow.Find() != nil {
		return systemDPI()
	}
	r, _, _ := procGetDpiForWindow.Call(hwnd)
	if r == 0 {
		return systemDPI()
	}
	return uint32(r)
}

// createWindow создаёт и показывает окно входа посередине рабочей области.
func createWindow() (uintptr, error) {
	var inst windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &inst); err != nil {
		return 0, err
	}
	cls, _ := windows.UTF16PtrFromString(windowClass)
	title, _ := windows.UTF16PtrFromString(windowTitle)
	icon, _, _ := procLoadIconW.Call(uintptr(inst), appIconID)
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	wc := wndClassEx{
		Style:      csHRedraw | csVRedraw,
		WndProc:    windows.NewCallback(wndProc),
		Instance:   inst,
		Icon:       icon,
		Cursor:     cursor,
		Background: colorWindow + 1,
		ClassName:  cls,
		IconSm:     icon,
	}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return 0, err
	}

	dpi := systemDPI()
	w, h := scale(windowWidth, dpi), scale(windowHeight, dpi)
	var work rect
	x, y := int32(0), int32(0)
	if r, _, _ := procSystemParametersInfo.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&work)), 0); r != 0 {
		x = work.Left + max(0, (work.Right-work.Left-w)/2)
		y = work.Top + max(0, (work.Bottom-work.Top-h)/2)
	}
	hwnd, _, err := procCreateWindowExW.Call(0,
		uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(title)), wsOverlappedWindow,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h), 0, 0, uintptr(inst), 0)
	if hwnd == 0 {
		if err == nil || errors.Is(err, windows.ERROR_SUCCESS) {
			err = errors.New("CreateWindowExW не создал окно")
		}
		return 0, err
	}
	procShowWindow.Call(hwnd, swShowNormal)
	procUpdateWindow.Call(hwnd)
	procSetForegroundWindow.Call(hwnd)
	return hwnd, nil
}

func wndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	w := win
	ready := w != nil && w.embedded
	switch message {
	case wmSize:
		if ready {
			w.chromium.Resize()
		}
		return 0
	case wmMove:
		if ready {
			_ = w.chromium.NotifyParentWindowPositionChanged()
		}
		return 0
	case wmActivate:
		if ready && wParam&0xFFFF != 0 {
			w.chromium.Focus()
		}
	case wmGetMinMaxInfo:
		// lParam - указатель на MINMAXINFO из Windows.
		mmi := *(**minMaxInfo)(unsafe.Pointer(&lParam))
		dpi := windowDPI(hwnd)
		mmi.MinTrackSize = point{scale(minWidth, dpi), scale(minHeight, dpi)}
		return 0
	case wmDpiChanged:
		// lParam - предложенный Windows прямоугольник окна для нового DPI.
		r := *(**rect)(unsafe.Pointer(&lParam))
		procSetWindowPos.Call(hwnd, 0, uintptr(r.Left), uintptr(r.Top),
			uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), swpNoZOrder|swpNoActivate)
		return 0
	case wmTimer:
		if wParam == uaTimerID && w != nil {
			w.finish("")
		}
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, message, wParam, lParam)
	return r
}

// messageLoop крутит сообщения до WM_QUIT.
func messageLoop() {
	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			return
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}
