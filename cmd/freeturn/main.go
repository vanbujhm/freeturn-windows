// FreeTurn - окно, трей и профили. Туннель держит служба FreeTurnService, окно только
// управляет ею по именованному каналу.
//
// Аргументы:
//
//	--tray             окно при запуске скрыто, кроме состояния «Интернет заблокирован»
//	freeturn://...     ссылка на импорт профиля; запущенному окну её передаёт второй запуск
//	--vk-login         окно входа в VK; его запускает само окно, результат в stdout
//
// Для разработки есть сборка с тегом devconsole (см. dev_on.go): окно не проверяет владельца
// канала. В обычной сборке этого кода нет, канал обязан принадлежать LocalSystem.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"golang.org/x/sys/windows"

	"github.com/vanbujhm/freeturn-windows/frontend"
	"github.com/vanbujhm/freeturn-windows/internal/ipc"
	"github.com/vanbujhm/freeturn-windows/internal/model"
	"github.com/vanbujhm/freeturn-windows/internal/profile"
	"github.com/vanbujhm/freeturn-windows/internal/update"
	"github.com/vanbujhm/freeturn-windows/internal/vklogin"
)

// Задаются при сборке: -ldflags "-X main.version=1.2.3 -X main.updateRepo=владелец/имя".
// Пустой updateRepo отключает проверку новой версии совсем.
var (
	version    = "dev"
	updateRepo = ""
)

const (
	appName    = "FreeTurn"
	instanceID = "com.freeturn.windows"
	linkScheme = "freeturn://"

	dialTimeout = 2 * time.Second
	// quitDisconnectLimit - сколько выход из программы ждёт отключения туннеля, потом выходит
	// всё равно.
	quitDisconnectLimit = 10 * time.Second

	windowWidth, windowHeight = 420, 640

	// updateFirstDelay - пауза до первой проверки версии, updateEvery - период следующих.
	updateFirstDelay = 30 * time.Second
	updateEvery      = 24 * time.Hour
	updateFailedLog  = "не удалось проверить новую версию"

	// wmEndSession приходит скрытому окну потока Wails при выходе из системы и выключении.
	wmEndSession = 0x0016
)

func main() {
	// Окно входа в VK - отдельный процесс без Wails и без проверки единственного экземпляра.
	if isVKLogin(os.Args[1:]) {
		os.Exit(vklogin.Main())
	}
	if err := run(os.Args[1:]); err != nil {
		fatal(err.Error())
	}
}

// isVKLogin: процесс запущен окном как окно входа в VK.
func isVKLogin(args []string) bool {
	return slices.Contains(args, vklogin.Flag)
}

// fatal показывает окно сообщения и завершает программу: окна приложения ещё нет.
func fatal(msg string) {
	text, _ := windows.UTF16PtrFromString(msg)
	title, _ := windows.UTF16PtrFromString(appName)
	windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONERROR)
	os.Exit(1)
}

// dataDir возвращает %LOCALAPPDATA%\FreeTurn.
func dataDir() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return "", errors.New("не задана папка LOCALAPPDATA")
	}
	return filepath.Join(base, appName), nil
}

// desktopDir возвращает рабочий стол пользователя, с учётом переноса в OneDrive.
func desktopDir() (string, error) {
	if dir, err := windows.KnownFolderPath(windows.FOLDERID_Desktop, 0); err == nil && dir != "" {
		return dir, nil
	}
	home := os.Getenv("USERPROFILE")
	if home == "" {
		return "", errors.New("не задана папка USERPROFILE")
	}
	return filepath.Join(home, "Desktop"), nil
}

// linkArg ищет среди аргументов ссылку freeturn://. Windows передаёт её обработчику схемы
// одним аргументом, возможно с кавычками.
func linkArg(args []string) string {
	for _, a := range args {
		a = strings.Trim(strings.TrimSpace(a), `"`)
		if len(a) >= len(linkScheme) && strings.EqualFold(a[:len(linkScheme)], linkScheme) {
			return a
		}
	}
	return ""
}

// showOnSecondLaunch решает, показывать ли окно по второму запуску: автозапуск с --tray
// без ссылки не должен выдвигать окно, остальное это действие человека.
func showOnSecondLaunch(args []string) bool {
	return !hasTrayFlag(args) || linkArg(args) != ""
}

// marshalError отдаёт интерфейсу ошибки API как JSON с кодом.
func marshalError(err error) []byte {
	var ae *Error
	if !errors.As(err, &ae) {
		return nil
	}
	b, jerr := json.Marshal(ae)
	if jerr != nil {
		return nil
	}
	return b
}

// loadSettings читает настройки. Неразобранный файл не мешает запуску: берутся значения по
// умолчанию, reset говорит об этом интерфейсу. profile.LoadSettings сам молча подменяет
// битый JSON значениями по умолчанию, поэтому файл проверяется ещё раз.
func loadSettings(path string) (s profile.Settings, reset bool) {
	s, err := profile.LoadSettings(path)
	if err != nil {
		return s, true
	}
	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		return s, !errors.Is(rerr, os.ErrNotExist)
	}
	var probe profile.Settings
	return s, json.Unmarshal(raw, &probe) != nil
}

// disconnectWithin просит службу отключить туннель и ждёт не дольше limit.
func disconnectWithin(svc Service, limit time.Duration) {
	done := make(chan struct{})
	go func() {
		_ = svc.Disconnect()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(limit):
	}
}

func run(args []string) error {
	dev := devConsoleEnabled()
	trayMode := hasTrayFlag(args)

	var (
		app      *application.App
		win      *application.WebviewWindow
		tr       *tray
		sup      *supervisor
		quitting atomic.Bool
		quitOnce sync.Once
		ready    atomic.Bool // окно и трей созданы, второй экземпляр можно обслужить
	)
	// Проверка версии живёт до выхода из программы.
	updateCtx, stopUpdates := context.WithCancel(context.Background())
	defer stopUpdates()
	api := new(API)
	// События уходят только главному окну: app.Event.Emit рассылает событие всем окнам, а
	// другое окно Wails могло бы показывать чужие скрипты (см. isolation.go).
	emit := newMainEmitter(func(ev *application.CustomEvent) {
		if win != nil {
			win.DispatchWailsEvent(ev)
		}
	})
	// Окно входа в VK - этот же exe с флагом vklogin.Flag. Общее у подключения, настроек и
	// запасного пути: окно одно.
	login := newVKLogin(func(ctx context.Context) (vklogin.Result, error) {
		exe, err := os.Executable()
		if err != nil {
			return vklogin.Result{}, err
		}
		return vklogin.Run(ctx, exe)
	})
	watcher := &vkLoginWatcher{login: login, logf: func(line string) { emit(eventLog, line) }}
	showWindow := func() {
		win.Show()
		win.UnMinimise()
		win.Focus()
	}

	// Приложение создаётся первым: здесь второй экземпляр передаёт аргументы первому и
	// выходит, ничего не прочитав и не показав диалогов. Данные читаются ниже.
	app = application.New(application.Options{
		Name:         appName,
		Services:     []application.Service{application.NewService(api)},
		MarshalError: marshalError,
		Assets: application.AssetOptions{
			Handler: application.BundledAssetFileServer(frontend.Assets),
			// Вызовы Wails принимаются только от главного окна: другое окно могло бы показывать
			// чужие скрипты (см. isolation.go).
			Middleware: runtimeGuard,
		},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true,
			// Выход из системы: окно не мешает ему и перед концом просит службу отключить
			// туннель. Остальное делает Wails (WM_ENDSESSION закрывает приложение).
			WndProcInterceptor: func(_ uintptr, msg uint32, wParam, _ uintptr) (uintptr, bool) {
				if msg == wmEndSession && wParam != 0 {
					quitting.Store(true)
					if sup != nil {
						disconnectWithin(sup, quitDisconnectLimit)
					}
				}
				return 0, false
			},
		},
		SingleInstance: &application.SingleInstanceOptions{
			UniqueID: instanceID,
			OnSecondInstanceLaunch: func(d application.SecondInstanceData) {
				if !ready.Load() {
					return
				}
				if showOnSecondLaunch(d.Args) {
					showWindow()
				}
				if raw := linkArg(d.Args); raw != "" {
					if err := api.handleLink(raw); err != nil {
						app.Dialog.Error().SetTitle(appName).SetMessage(errText(err)).Show()
					}
				}
			},
		},
		OnShutdown: func() {
			stopUpdates()
			login.Close() // процесс окна входа не переживает программу
			if sup != nil {
				sup.Stop()
			}
		},
	})

	dir, err := dataDir()
	if err != nil {
		return err
	}
	// Убитое окно входа оставляет папку профиля; убираем до того, как стартует новое.
	vklogin.CleanStale(dir)
	// Повреждённый файл профилей не мешает запуску: Store остаётся читаемым и пустым,
	// окно предложит ResetProfiles. Любая другая ошибка Open фатальна.
	store, err := profile.Open(filepath.Join(dir, "profiles.dat"))
	corrupt := errors.Is(err, profile.ErrCorrupt)
	if err != nil && !corrupt {
		return fmt.Errorf("Не удалось открыть профили: %w", err)
	}
	settingsPath := filepath.Join(dir, "settings.json")
	settings, settingsReset := loadSettings(settingsPath)

	var owner *windows.SID
	if !dev {
		if owner, err = ipc.ServiceOwner(); err != nil {
			return fmt.Errorf("Не удалось определить владельца канала службы: %w", err)
		}
	}
	// Запись в автозапуск следует настройке, по умолчанию она включена. Сбой не мешает
	// запуску: окно работает и без автозапуска, о сбое узнает журнал. Сборка для разработки
	// себя в автозапуск не пишет.
	var startupLogs []string
	if !dev {
		if err := setAutostart(settings.Autostart); err != nil {
			startupLogs = append(startupLogs, "не удалось обновить запуск с Windows")
		}
	}

	sup = newSupervisor(
		func(onEvent func(ipc.Event)) (serviceConn, error) {
			c, err := ipc.Dial(ipc.PipePath, dialTimeout, owner, onEvent)
			if err != nil {
				return nil, err
			}
			return c, nil
		},
		func(ev ipc.Event) {
			switch ev.Kind {
			case ipc.KindStatus:
				if ev.Status != nil {
					emit(eventStatus, *ev.Status)
					tr.SetPhase(ev.Status.Phase)
					watcher.Update(*ev.Status)
				}
			case ipc.KindLog:
				emit(eventLog, ev.Log)
			}
		},
		func() {
			emit(eventServiceDown)
			tr.SetDown()
			watcher.Update(model.Status{})
		},
		func(st model.Status, first bool) {
			tr.SetPhase(st.Phase)
			watcher.Update(st)
			api.onServiceUp(st, first)
			if first && trayMode && st.Phase == model.PhaseBlocked {
				showWindow()
			}
		},
	)
	watcher.svc = sup

	api.init(apiDeps{
		Service:       sup,
		Store:         store,
		Corrupt:       corrupt,
		Settings:      settings,
		SettingsReset: settingsReset,
		SettingsPath:  settingsPath,
		Emit:          emit,
		SetAutostart: func(on bool) error {
			if dev {
				return nil
			}
			return setAutostart(on)
		},
		DesktopDir: desktopDir,
		PickFile: func(title, filterName, pattern string) (string, error) {
			d := app.Dialog.OpenFile().SetTitle(title).AddFilter(filterName, pattern)
			if win != nil {
				d = d.AttachToWindow(win)
			}
			return d.PromptForSingleSelection()
		},
		VKLogin: login,
	})

	win = app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:   "main",
		Title:  appName,
		URL:    "/",
		Width:  windowWidth,
		Height: windowHeight,
		Hidden: trayMode,
	})
	mainWindowID.Store(uint32(win.ID()))
	// Крестик сворачивает в трей, туннель продолжает работать. При выходе (меню трея или
	// конец сеанса Windows) окно закрывается как обычно.
	win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		if quitting.Load() {
			return
		}
		win.Hide()
		e.Cancel()
	})

	quit := func() {
		quitOnce.Do(func() {
			go func() {
				// Плановый выход отключает туннель, но не зависает на службе, которая молчит.
				disconnectWithin(sup, quitDisconnectLimit)
				quitting.Store(true)
				app.Quit()
			}()
		})
	}

	tr = newTray(app, trayActions{
		Open: showWindow,
		Quit: quit,
		Toggle: func() {
			go func() {
				if tr.offersDisconnect() {
					if err := api.Disconnect(); err != nil {
						emit(eventLog, "не удалось отключить: "+errText(err))
					}
					return
				}
				id := api.Settings().LastProfileID
				if id == "" {
					showWindow() // профиль ещё не выбирали
					return
				}
				if err := api.Connect(id); err != nil {
					emit(eventLog, "не удалось подключить: "+errText(err))
					showWindow()
				}
			}()
		},
	})

	app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		for _, line := range startupLogs {
			emit(eventLog, line)
		}
		sup.Start()
		go update.Watch(updateCtx, &http.Client{}, updateRepo, version, updateFirstDelay, updateEvery,
			func(r update.Release) { api.setUpdate(UpdateInfo{Version: r.Version, URL: r.URL}) },
			func() { emit(eventLog, updateFailedLog) })
		if raw := linkArg(args); raw != "" {
			if err := api.handleLink(raw); err != nil {
				app.Dialog.Error().SetTitle(appName).SetMessage(errText(err)).Show()
			}
		}
	})
	ready.Store(true)
	return app.Run()
}
