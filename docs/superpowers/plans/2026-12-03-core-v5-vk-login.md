# Ядро 5.0.0 и вход в VK. План реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** перевести FreeTurn для Windows на ядро free-turn-proxy 5.0.0: убрать капчу и дать человеку войти в VK через окно входа, куки которого служба передаёт ядру.

**Architecture:** служба получает от ядра фазу `auth_required` и команды окна `SetVKSession`/`CancelVKAuth`/`ClearVKSession` по каналу. Окно интерфейса входит в VK до `Connect` (или по фазе `vk_login`), запуская `freeturn.exe --vk-login`. Это отдельный процесс с окном WebView2 на `go-webview2`, он отдаёт куки строкой с меткой в stdout.

**Tech Stack:** Go 1.27.4, Wails 3, `github.com/wailsapp/go-webview2` v1.0.23, TypeScript + vitest.

**Spec:** `docs/superpowers/specs/2026-12-03-core-v5-vk-login-design.md`

## Global Constraints

- Ядро: `replace github.com/samosvalishe/free-turn-proxy => github.com/hackdiaz-dev/free-turn-proxy v1.8.1-0.20261202191205-ece7da66058b`.
- `go 1.27.4` в `go.mod`; тулчейн скачивается сам (`GOTOOLCHAIN=auto`).
- Строка куки VK никогда не пишется в журнал службы, журнал окна, диагностику, события и ответы канала, ни целиком, ни частью. Ошибка разбора куки отдаётся фиксированным текстом `куки VK не подходят`.
- Фаза `vk_login`, код ошибки `vk_login`; капчи (`captcha`, `CaptchaURL`, `AutoCaptchaURL`, `ManualCaptcha`, `AdvancedCaptcha`, `captcha_failed`, `anon_blocked`) нигде не остаётся.
- Метка протокола окна входа: `FREETURN-VK-LOGIN ` (с пробелом), предел чтения stdout 64 КиБ.
- Окно входа: заголовок `Вход в VK`, 480x720, минимум 360x560, старт `https://vk.ru/`, папка данных `%LOCALAPPDATA%\FreeTurn\vk-login-<случайное>`.
- Признак входа: кука `remixsid` у `https://vk.ru/`, не пустая и не `DELETED`.
- Приоритет одноимённых куки: `login.vk.ru` > `vk.ru` > `api.vk.ru`.
- Тексты интерфейса берутся дословно из спеки (разделы 4, 7, 8).
- Коммиты на русском в стиле репозитория (`feat:`, `fix:`, `chore:`, `docs:`) и с подписью `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Папку `internal/logo/assets/` не добавлять.

## Review Focus

1. **`Connect` и `ArmBlock` сбрасывают `model.Status` целиком** (`*st = model.Status{...}`). Признак `VKSession` при этом не должен теряться. Тест: Задача 2, `TestVKSessionSurvivesConnect`.
2. **Вывод `go-webview2` в stdout до строки с меткой и после неё.** Он печатает ошибки в stdout. Родитель должен найти строку с меткой среди мусора, а строку без метки считать отсутствием входа. Тест: Задача 5, `TestParseOutputNoise`.
3. **Человек жмёт «Подключить», окно входа уже открыто, и тут служба присылает `vk_login`.** Должно остаться одно окно, а не два процесса. Тест: Задача 7, `TestVKLoginSingleFlight`.
4. **Старые `profiles.dat`/`settings.json` и ссылки `freeturn://` с `ManualCaptcha`, `AdvancedCaptcha` и `mcap=true`.** Они должны читаться без ошибки. Тесты: Задача 3.
5. **Фаза ушла из `vk_login` по «Отключить», а окно входа ещё открыто.** Процесс окна закрывается, `CancelVKAuth` не отправляется. Тест: Задача 7, `TestWatcherStopsOnPhaseLeave`.

---

### Task 1: Ядро 5.0.0, corehost и служба

**Files:**
- Modify: `go.mod`, `go.sum`
- Modify: `internal/corehost/host.go`, `internal/corehost/config.go`, `internal/corehost/classify.go`
- Modify: `internal/corehost/config_test.go`, `internal/corehost/classify_test.go`
- Modify: `internal/model/status.go` (только коды ошибок)
- Modify: `internal/engine/deps.go`, `internal/engine/engine.go:634`, `internal/engine/fakes_test.go` (сигнатура `Start`)
- Modify: `cmd/freeturn-service/service.go:114-140` (`coreSink`, `coreTarget`)
- Create: `scripts/notices/main.go` (`//go:build ignore`)
- Modify: `LICENSES/THIRD-PARTY-NOTICES.txt`

**Interfaces:**
- Produces:
  - `model.ErrVKLogin ErrorCode = "vk_login"`; удалены `ErrCaptchaFailed`, `ErrAnonBlocked`.
  - `corehost.BuildConfigJSON(p model.Profile, listen netip.AddrPort, debug bool) (string, error)`.
  - `(*corehost.Host).Start(p model.Profile, listen netip.AddrPort) error`.
  - `(*corehost.Host)`: `SetVKSession(cookies, userAgent string) error`, `CancelVKAuth()`, `ClearVKSession() error`, `HasVKSession() bool`.
  - `engine.Core.Start(p model.Profile, listen netip.AddrPort) error`. VK-методы добавит Задача 2.

- [ ] **Step 1: Перейти на ядро.** Откатить незакоммиченный переход на 4.2.1 (`git checkout -- go.mod go.sum LICENSES/THIRD-PARTY-NOTICES.txt`). Затем выполнить `go mod edit -replace=github.com/samosvalishe/free-turn-proxy=github.com/hackdiaz-dev/free-turn-proxy@ece7da66058b07a11b8c945a1aa80c6368ec27ac` и `go mod tidy`. Ожидается: в `go.mod` есть `go 1.27.4` и `replace` с версией `v1.8.1-0.20261202191205-ece7da66058b`.

- [ ] **Step 2: Тесты corehost.** В `config_test.go` проверить, что в JSON секции `vk` нет ключей `manualCaptcha` и `advancedCaptcha`, а `mobile.ValidateConfig` принимает конфиг (пустая строка). В `classify_test.go` добавить случаи:

```go
{"VK_SESSION_REQUIRED", model.ErrVKLogin},
{"fatal: VK_SESSION_EXPIRED", model.ErrVKLogin},
{"VK_AUTH_CANCELLED", model.ErrVKLogin},
{"FATAL_CAPTCHA_FAILED_NO_STREAMS", model.ErrCore},
{"ANON_BLOCKED", model.ErrCore},
```

- [ ] **Step 3: Убедиться, что сборка падает.** Run: `go test ./internal/corehost/`. Expected: ошибка компиляции (`advancedCaptcha`, `ErrVKLogin`).

- [ ] **Step 4: Реализация.**
  - `BuildConfigJSON` без параметра капчи, ключи `manualCaptcha` и `advancedCaptcha` не пишутся.
  - `Classify` по спеке, раздел 6.
  - VK-методы `Host` — прямые обёртки над `mobile.SetVKSession`, `CancelVKAuth`, `ClearVKSession`, `HasVKSession`.
  - `engine.Core.Start` и вызов в `engine.go:634` без флага; `fakeCore` без поля `advanced` (тесты движка про `advanced` удалить).
  - `coreTarget` без `OnCaptcha`, у `coreSink` вместо него:

```go
// OnVKAuthRequired: фазу движку передаёт OnState (auth_required), здесь только журнал.
func (s *coreSink) OnVKAuthRequired() { s.log(mobile.LevelInfo, "ядро просит вход в VK") }

// OnVKCookiesUpdated: ядро само пишет новые куки в vk_session.json. Строку куки нельзя
// ни писать в журнал, ни отправлять окну.
func (s *coreSink) OnVKCookiesUpdated(string) {}
```

  Метод `engine.OnCaptcha` пока остаётся: его удалит Задача 2.

- [ ] **Step 5: Сборщик уведомлений о лицензиях `scripts/notices/main.go`.** Запуск: `go run scripts/notices/main.go`. Программа переписывает `LICENSES/THIRD-PARTY-NOTICES.txt` в нынешнем формате:
  - шапка из 4 строк — как сейчас;
  - разделы `==== / <путь модуля> <версия>  —  <файл> / ====` по модулям из `go list -deps -f '{{with .Module}}{{.Path}} {{.Version}} {{.Dir}}{{with .Replace}} {{.Path}}@{{.Version}}{{end}}{{end}}' ./cmd/freeturn ./cmd/freeturn-service`, без главного модуля, по алфавиту;
  - файлы `LICENSE*`, `COPYING*`, `PATENTS*` из корня модуля, у замены — пометка `(замена: <путь>@<версия>)`;
  - после модулей — раздел лицензии Go (текст `$(go env GOROOT)/LICENSE`, заголовок как сейчас), раздел `github.com/bogdanfinn/fhttp <версия>` с нынешним текстом пояснения, если у модуля нет файла лицензии, и раздел `@wailsio/runtime` из нынешнего файла, скопированный как есть.

  Модуль без файла лицензии, кроме `fhttp`, — ошибка с его именем.

- [ ] **Step 6: Проверка.** Run: `go run scripts/notices/main.go && go build ./... && go vet ./... && go test ./internal/corehost/ ./internal/engine/ ./cmd/freeturn-service/`. Expected: всё OK. `git diff --stat LICENSES` показывает смену версий модулей ядра; среди модулей нет `tjfoc/gmsm`, есть `emmansun/gmsm`.

- [ ] **Step 7: Commit** — `chore: ядро free-turn-proxy 5.0.0`.

---

### Task 2: Движок: фаза `vk_login`, сессия VK, удаление капчи из окна

**Files:**
- Modify: `internal/model/status.go`
- Modify: `internal/engine/deps.go`, `internal/engine/engine.go`, `internal/engine/fakes_test.go`, тесты движка про капчу
- Modify: `internal/corehost/host.go` (уже содержит VK-методы, менять не нужно)
- Delete: `cmd/freeturn/captcha.go`, `cmd/freeturn/captcha_test.go`
- Modify: `cmd/freeturn/main.go` (убрать `captchaManager`), `cmd/freeturn/api.go` (убрать `OpenCaptchaInBrowser`, `codeNoCaptcha`), `cmd/freeturn/api_test.go`, `cmd/freeturn/tray.go:75`

**Interfaces:**
- Consumes: `engine.Core.Start(p, listen)` из Задачи 1.
- Produces:
  - `model.PhaseVKLogin Phase = "vk_login"` вместо `PhaseCaptcha`; у `model.Status` нет `CaptchaURL`/`AutoCaptchaURL`, есть `VKSession bool`.
  - `model.VKSession struct { Cookies, UserAgent string }`.
  - `engine.Core` дополнительно: `SetVKSession(cookies, userAgent string) error`, `CancelVKAuth()`, `ClearVKSession() error`, `HasVKSession() bool`.
  - `(*engine.Engine)`: `SetVKSession(model.VKSession) error`, `CancelVKAuth()`, `ClearVKSession() error`.
  - `engine.ErrVKCookies = errors.New("куки VK не подходят")`.

- [ ] **Step 1: Падающие тесты движка** (по образцу нынешних тестов капчи в `internal/engine`):

```go
func TestAuthRequiredSetsVKLogin(t *testing.T)        // OnCoreState("auth_required",0,12,"") -> Phase == PhaseVKLogin
func TestVKLoginPausesCoreTimeout(t *testing.T)       // в vk_login таймер CoreTimeout не срабатывает; после "connecting" отсчёт идёт заново и даёт ErrServerSilent
func TestVKLoginLeavesOnCoreProgress(t *testing.T)    // vk_login -> "connected" -> PhaseConnected (или Reconnecting, как restingPhase)
func TestAuthRequiredWhileConnected(t *testing.T)     // PhaseConnected + "auth_required" -> PhaseVKLogin
func TestVKSessionInStatus(t *testing.T)              // fakeCore.has=true при New -> Status().VKSession == true
func TestVKSessionSurvivesConnect(t *testing.T)       // VKSession=true, Connect -> в первом же статусе Connecting VKSession == true
func TestSetVKSessionRefreshes(t *testing.T)          // SetVKSession -> fakeCore получил куки и UA, OnChange со VKSession=true
func TestSetVKSessionBadCookies(t *testing.T)         // fakeCore.SetVKSession возвращает ошибку -> errors.Is(err, ErrVKCookies), текст ошибки ядра в err не попадает
func TestClearVKSessionRefreshes(t *testing.T)        // ClearVKSession -> VKSession=false
func TestCoreErrorRefreshesVKSession(t *testing.T)    // has меняется на false, OnCoreState("error",…,"VK_SESSION_EXPIRED") -> Code ErrVKLogin, VKSession=false
```

  У `fakeCore` появляются поля `has bool`, `cookies`, `ua string`, `setErr error` и вызовы `core.vk.set`/`core.vk.cancel`/`core.vk.clear` в `log`.

- [ ] **Step 2: Run** `go test ./internal/engine/`. Expected: ошибки компиляции и FAIL.

- [ ] **Step 3: Реализация.**
  - Константа `coreCaptcha` заменяется на `coreAuthRequired = "auth_required"`.
  - `auth_required` ставит `PhaseVKLogin` (и из `Connected`). Сигнал в канал сессии, переименованный из `captcha` в `vkLogin`.
  - Выход из `vk_login` по `connecting`/`connected` — через `restingPhase`.
  - `waitCore` и `captchaOpen` переименовываются в `vkLoginOpen`: условие — фаза `vk_login`.
  - `OnCaptcha` и `signalCaptcha` удаляются, `markConnected` использует `PhaseVKLogin`.
  - Признак сессии — поле `Engine.vkSession bool` под `e.mu`, его ставит в статус `snapshot()`, поэтому сброс `*st = …` его не теряет.
  - `refreshVKSession()` вызывает `Core.HasVKSession()` без `e.mu`, затем `update`, только если значение изменилось. Вызывается в `New`, после `SetVKSession`/`ClearVKSession` и в `OnCoreState` для `auth_required` и `error`.

- [ ] **Step 4: Убрать капчу из окна.** Удалить `cmd/freeturn/captcha.go`, `captcha_test.go`, переменную `captcha` и её вызовы в `main.go`, `OpenCaptchaInBrowser` и `codeNoCaptcha` в `api.go` (и их тесты). В `tray.go:75` `PhaseCaptcha` заменить на `PhaseVKLogin`. `isolation.go` не трогать.

- [ ] **Step 5: Run** `go build ./... && go vet ./... && go test ./internal/... ./cmd/...`. Expected: PASS. `rg -i captcha --type go` находит только `isolation.go` и комментарии. Сборка фронтенда (`npm run build`) до Задачи 8 может падать на старой привязке `OpenCaptchaInBrowser`: Go встраивает уже собранный `frontend/dist`, так что `go build` это не мешает.

- [ ] **Step 6: Commit** — `feat: фаза входа в VK вместо капчи в движке`.

---

### Task 3: Модель профиля и настроек без капчи

**Files:**
- Modify: `internal/model/profile.go` (удалить `ManualCaptcha`, `Options.AdvancedCaptcha`)
- Modify: `internal/link/link.go:83`, `internal/link/*_test.go`
- Modify: `cmd/freeturnctl/main.go:13,46,67-68`, `cmd/freeturnctl/main_test.go`
- Modify: тесты `internal/profile`

**Interfaces:**
- Produces: `model.Profile` без `ManualCaptcha`; `model.Options` без `AdvancedCaptcha`.

- [ ] **Step 1: Падающие тесты.**
  - `internal/link`: `TestParseIgnoresMcap` — ссылка с `mcap=true` разбирается без ошибки, профиль равен разбору той же ссылки без `mcap`.
  - `internal/profile`: `TestOldProfileWithManualCaptcha` — записанный старым форматом профиль с `"ManualCaptcha":true` открывается, остальные поля целы.
  - `TestOldSettingsWithAdvancedCaptcha` — `settings.json` с `"AdvancedCaptcha":true` в `Options` читается без сброса настроек (`settingsReset == false`).
  - `cmd/freeturnctl`: файл с `"manualCaptcha":true` читается.

  Примеры старых данных собрать из нынешних тестов.

- [ ] **Step 2: Run** `go test ./internal/link/ ./internal/profile/ ./cmd/freeturnctl/ ./cmd/freeturn/`. Expected: FAIL или ошибки компиляции.

- [ ] **Step 3: Реализация.** Удалить поля и их чтение. Пример в комментарии `freeturnctl` — без `manualCaptcha`. Если чтение `profiles.dat` или `settings.json` где-то строгое, неизвестное поле должно молча отбрасываться.

- [ ] **Step 4: Run** `go build ./... && go test ./...`. Expected: PASS.

- [ ] **Step 5: Commit** — `refactor: убрать ручную и продвинутую капчу из профиля и настроек`.

---

### Task 4: Команды канала для сессии VK

**Files:**
- Modify: `internal/ipc/protocol.go`, `internal/ipc/server.go`, `internal/ipc/client.go`, `internal/ipc/ipc_test.go`
- Modify: `cmd/freeturn-service/commands.go`, `cmd/freeturn-service/commands_test.go` (или файл, где лежат тесты `commands`)

**Interfaces:**
- Consumes: `(*engine.Engine).SetVKSession/CancelVKAuth/ClearVKSession`, `engine.ErrVKCookies`, `model.VKSession` из Задачи 2.
- Produces:
  - методы `methodSetVKSession = "SetVKSession"`, `methodCancelVKAuth = "CancelVKAuth"`, `methodClearVKSession = "ClearVKSession"`;
  - `request.VKSession *model.VKSession` с json `vkSession,omitempty`;
  - `ipc.Handler` дополнительно: `SetVKSession(model.VKSession) error`, `CancelVKAuth()`, `ClearVKSession() error`;
  - `(*ipc.Client)`: `SetVKSession(model.VKSession) error`, `CancelVKAuth() error`, `ClearVKSession() error`.

- [ ] **Step 1: Падающие тесты в `ipc_test.go`.**
  - `TestSetVKSessionReachesHandler` — обработчик получил те же `Cookies` и `UserAgent`.
  - `TestSetVKSessionError` — ошибка обработчика `куки VK не подходят` приходит клиенту тем же текстом.
  - `TestSetVKSessionWithoutBody` — запрос `SetVKSession` без `vkSession` отключает клиента, как `Connect` без тела.
  - `TestCancelAndClearVKSession`.
  - `TestServerMsgHasNoCookies` — `reflect` по `response`, `eventMsg`, `serverMsg`: ни одного поля типа `model.VKSession` или `*model.VKSession`, по образцу проверки `ConnectRequest`, если она есть.
  - В тестах `commands`: три метода доходят до `tunnelControl`.

- [ ] **Step 2: Run** `go test ./internal/ipc/ ./cmd/freeturn-service/`. Expected: FAIL.

- [ ] **Step 3: Реализация.** Ветки в `handle` и методы клиента по образцу `Disconnect`/`ClearQueries`. `tunnelControl` и `commands` получают три метода. `commands` держит `c.mu`, как `Connect`. `SetVKSession` и `ClearVKSession` работают без подключения.

- [ ] **Step 4: Run** `go test ./internal/ipc/ ./cmd/freeturn-service/ && go vet ./...`. Expected: PASS.

- [ ] **Step 5: Commit** — `feat: команды канала для сессии VK`.

---

### Task 5: Пакет `internal/vklogin`: протокол, куки, запуск процесса

**Files:**
- Create: `internal/vklogin/vklogin.go`, `internal/vklogin/run.go`, `internal/vklogin/vklogin_test.go`, `internal/vklogin/run_test.go`

**Interfaces:**
- Produces:

```go
const Marker = "FREETURN-VK-LOGIN "
const Flag = "--vk-login"
const maxOutput = 64 << 10

type Result struct {
	Cookies   string `json:"cookies,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
	Error     string `json:"error,omitempty"` // "webview2_missing"
}
type Cookie struct{ Name, Value, Domain string }

var ErrCancelled = errors.New("вход в VK не выполнен")
var ErrWebView2Missing = errors.New("нет WebView2 Runtime")

func FormatResult(r Result) string                     // Marker + JSON, без перевода строки
func ParseOutput(out []byte) (Result, error)           // последняя строка с Marker; нет строки -> ErrCancelled; Error=="webview2_missing" -> ErrWebView2Missing; пустые Cookies -> ErrCancelled
func NavigationAllowed(raw string) bool                // только https с хостом; about:blank разрешён (пустые окна WebView2)
func LoggedIn(vk []Cookie) bool                        // есть remixsid, Value != "" и != "DELETED" без учёта регистра
func PickCookies(login, vk, api []Cookie) string       // "a=1; b=2": одна кука на имя, приоритет login > vk > api, порядок — по первому появлению в login, vk, api
func CleanStale(dir string)                            // удаляет dir\vk-login-* (ошибки игнорируются)
func Run(ctx context.Context, exe string) (Result, error) // exe Flag; stdout через io.LimitReader(maxOutput+1); stderr в io.Discard; ctx отменён -> Kill и ctx.Err()
```

- [ ] **Step 1: Падающие тесты в `vklogin_test.go`.**

```go
func TestFormatParseRoundTrip(t *testing.T)   // ParseOutput([]byte(FormatResult(r)+"\n")) == r
func TestParseOutputNoise(t *testing.T)        // "[WebView2 Error] x\n"+FormatResult(r)+"\nstack...\n" -> r
func TestParseOutputNoMarker(t *testing.T)     // "[WebView2 Error] x\n" -> ErrCancelled
func TestParseOutputBrokenJSON(t *testing.T)   // Marker+"{\"cookies\":" -> ErrCancelled
func TestParseOutputTooBig(t *testing.T)       // > 64 КиБ -> ошибка, не ErrCancelled, в тексте ошибки нет куки
func TestParseOutputWebView2(t *testing.T)     // FormatResult(Result{Error:"webview2_missing"}) -> ErrWebView2Missing
func TestNavigationAllowed(t *testing.T)       // https://id.vk.ru/x true; https://ok.ru true; http://vk.ru false; javascript:… false; file:///c:/ false; https:// (без хоста) false; about:blank true
func TestLoggedIn(t *testing.T)                // нет remixsid false; "" false; "DELETED" false; "deleted" false; "abc" true
func TestPickCookies(t *testing.T)             // login{remixsid=L}, vk{remixsid=V, a=1}, api{b=2} -> "remixsid=L; a=1; b=2"
func TestCleanStale(t *testing.T)              // удаляет vk-login-1, vk-login-x, не трогает другое
```

  В `run_test.go` дочерний процесс — сам тестовый бинарник: `TestMain` по переменной окружения `VKLOGIN_HELPER=ok|none|sleep` печатает `FormatResult`, ничего не печатает или спит. `Run` получает `os.Args[0]`, а режим передаётся через окружение процесса:
  - `TestRunOK`;
  - `TestRunNoResult` — `ErrCancelled`;
  - `TestRunCancel` — отмена ctx убивает спящий процесс меньше чем за 2 с.

- [ ] **Step 2: Run** `go test ./internal/vklogin/`. Expected: ошибки компиляции.

- [ ] **Step 3: Реализация** по сигнатурам выше. Окно у дочернего процесса своё, поэтому `SysProcAttr` не нужен.

- [ ] **Step 4: Run** `go test ./internal/vklogin/ && go vet ./internal/vklogin/`. Expected: PASS.

- [ ] **Step 5: Commit** — `feat: протокол окна входа в VK`.

---

### Task 6: Окно входа `freeturn.exe --vk-login`

**Files:**
- Create: `internal/vklogin/window_windows.go`
- Modify: `cmd/freeturn/main.go` (`main`)
- Modify: `go.mod`, `go.sum`, `LICENSES/THIRD-PARTY-NOTICES.txt` (через `go run scripts/notices/main.go`)

**Interfaces:**
- Consumes: всё из Задачи 5.
- Produces: `func Main() int` в `internal/vklogin` (только windows) — код выхода процесса. Результат уходит в stdout строкой `FormatResult`.

- [ ] **Step 1: Режим в `main`.** Если в `os.Args[1:]` есть `vklogin.Flag`, то `os.Exit(vklogin.Main())` до вызова `run`, до Wails и до проверки единственного экземпляра. Тест в `main_test.go`: функция разбора `isVKLogin(args []string) bool` — true для `["--vk-login"]`, false для `["--tray"]` и `[]`.

- [ ] **Step 2: `Main()`** по разделу 7 спеки:
  - `CleanStale(%LOCALAPPDATA%\FreeTurn)`;
  - проверка рантайма через `webviewloader.GetAvailableCoreWebView2BrowserVersionString("")`: ошибка или пусто — печать `FormatResult(Result{Error:"webview2_missing"})`, возврат 0;
  - временная папка `vk-login-<16 hex>`, после выхода — `os.RemoveAll` с тремя попытками через 300 мс (WebView2 держит файлы после закрытия);
  - окно Win32 с собственным циклом сообщений (`golang.org/x/sys/windows`), размеры и заголовок из Global Constraints;
  - `edge.NewChromium()`, `DataPath` — временная папка, `SetErrorCallback` пишет только в stderr и закрывает окно (без `os.Exit`); `SetGlobalPermission(Deny)`; `PutIsPasswordAutosaveEnabled(false)`, `PutIsGeneralAutofillEnabled(false)`; `Embed(hwnd)`, `Navigate("https://vk.ru/")`;
  - `NavigationStarting` и `NewWindowRequested` — через `pkg/webview2` (`ICoreWebView2.AddNavigationStarting`, `AddNewWindowRequested`) с приведением указателя на `ICoreWebView2` из `edge`. Запрещённый `NavigationAllowed` — `Cancel`. Новое окно — `Handled=true` и `Navigate(uri)` в текущем, если адрес разрешён;
  - `NavigationCompletedCallback`:
    - ошибка сети на `vk.ru` — `NavigateToString` с текстом «Не удаётся открыть VK. Если FreeTurn подключён или включена блокировка, отключитесь и войдите в VK в настройках FreeTurn» и кнопкой «Повторить» (`location.href='https://vk.ru/'`);
    - иначе асинхронный `pkg/webview2` `GetCookies` для трёх адресов. При `LoggedIn` — `Eval("navigator.userAgent")` через `ExecuteScript`, затем печать `FormatResult` с `PickCookies` и закрытие окна;
  - закрытие окна человеком — возврат 1 без печати.

  Если `edge.Chromium` мешает подписке, допустимо построить окно прямо на `pkg/webview2`.

- [ ] **Step 3: Зависимость и лицензии.** Run: `go get github.com/wailsapp/go-webview2@v1.0.23 && go mod tidy && go run scripts/notices/main.go`. Expected: в уведомлениях есть `github.com/wailsapp/go-webview2` и `github.com/jchv/go-winloader`.

- [ ] **Step 4: Ручная проверка.** Run: `go build -o "$env:TEMP\ft-vk.exe" ./cmd/freeturn; & "$env:TEMP\ft-vk.exe" --vk-login | Select-String '^FREETURN-VK-LOGIN' | ForEach-Object { ($_ -split '"cookies":"')[1].Split(';').ForEach({ $_.Split('=')[0].Trim() }) }`. Человек входит в VK. Expected: печатаются только имена куки, среди них `remixsid`. Если входа нет, а `remixsid` отсутствует, имя куки-признака уточняется по фактическим именам, константа и тест `TestLoggedIn` обновляются. Ещё проверить: закрытие окна без входа — пустой вывод и код 1; папка `vk-login-*` в `%LOCALAPPDATA%\FreeTurn` исчезла; вход через «Войти другим способом» (VK ID, OK) не обрывается.

- [ ] **Step 5: Run** `go build ./... && go vet ./... && go test ./internal/vklogin/ ./cmd/freeturn/`. Expected: PASS.

- [ ] **Step 6: Commit** — `feat: окно входа в VK в отдельном процессе`.

---

### Task 7: Окно интерфейса: вход до подключения, запасной путь, выход

**Files:**
- Create: `cmd/freeturn/vklogin.go`, `cmd/freeturn/vklogin_test.go`
- Modify: `cmd/freeturn/api.go` (`Service`, `Connect`, новые методы, коды ошибок), `cmd/freeturn/supervisor.go` (три метода), `cmd/freeturn/main.go` (подключение наблюдателя к потоку статусов), `cmd/freeturn/api_test.go`, `cmd/freeturn/supervisor_test.go`

**Interfaces:**
- Consumes: `vklogin.Run`, `vklogin.Result`, `vklogin.ErrCancelled`, `vklogin.ErrWebView2Missing`, `(*ipc.Client).SetVKSession/CancelVKAuth/ClearVKSession`.
- Produces:

```go
// vklogin.go
type vkLogin struct { /* run func(ctx) (vklogin.Result, error); один процесс за раз */ }
func newVKLogin(run func(context.Context) (vklogin.Result, error)) *vkLogin
func (l *vkLogin) Do(ctx context.Context) (vklogin.Result, error) // идущий вход: ждать его результат; ctx отменяет только ожидание
func (l *vkLogin) Stop()                                         // убить идущий процесс

type vkLoginWatcher struct { /* login *vkLogin; svc Service; logf func(string) */ }
func (w *vkLoginWatcher) Update(st model.Status)                 // как captchaManager.Update: фаза стала vk_login -> вход; ушла -> Stop

// api.go
Service += SetVKSession(model.VKSession) error; CancelVKAuth() error; ClearVKSession() error
func (a *API) VKLogin() error   // вход и SetVKSession; используется настройками и кнопкой на главном экране
func (a *API) VKLogout() error  // ClearVKSession; при фазе не idle/error -> codeVKBusy
const codeVKLoginCancelled = "vk_login_cancelled"
const codeWebView2Missing  = "webview2_missing"
const codeVKLoginFailed    = "vk_login_failed"
const codeVKBusy           = "vk_busy"
const eventVKLogin         = "vkLogin" // bool: окно входа открыто (true) / закрыто (false), только главному окну
```

  `apiDeps` получает поле `VKLogin *vkLogin`.

- [ ] **Step 1: Падающие тесты** (фейковый `run` с каналами вместо процесса, фейковый `Service`).

```go
func TestVKLoginSingleFlight(t *testing.T)        // два Do одновременно -> run вызван один раз, оба получили одинаковый Result
func TestVKLoginStopKills(t *testing.T)            // Stop во время run -> ctx run отменён, Do возвращает ошибку
func TestWatcherLogsInOnPhase(t *testing.T)        // Update(vk_login) -> run; Result с куки -> svc.SetVKSession с теми же куки и UA
func TestWatcherCancelsOnNoLogin(t *testing.T)     // run -> ErrCancelled -> svc.CancelVKAuth
func TestWatcherWebView2Missing(t *testing.T)      // run -> ErrWebView2Missing -> svc.CancelVKAuth, в logf "Для входа в VK нужен WebView2 Runtime"
func TestWatcherStopsOnPhaseLeave(t *testing.T)    // Update(vk_login), затем Update(idle) -> Stop, CancelVKAuth не вызван
func TestWatcherNoDoubleStart(t *testing.T)        // Update(vk_login) дважды -> run один раз
func TestConnectLogsInFirst(t *testing.T)          // профиль vk, Status.VKSession=false -> run, затем SetVKSession, затем Connect (порядок вызовов)
func TestConnectNoLoginNoConnect(t *testing.T)     // run -> ErrCancelled -> Connect не вызван, ошибка codeVKLoginCancelled
func TestConnectWebView2Missing(t *testing.T)      // -> codeWebView2Missing
func TestConnectDirectSkipsLogin(t *testing.T)     // Provider "direct" -> run не вызван
func TestConnectWithSessionSkipsLogin(t *testing.T)// VKSession=true -> run не вызван
func TestConnectEmitsVKLoginEvent(t *testing.T)    // события eventVKLogin true, затем false
func TestVKLogoutBusy(t *testing.T)                // Phase connected -> codeVKBusy, ClearVKSession не вызван
func TestVKLogoutIdle(t *testing.T)                // Phase idle -> ClearVKSession
func TestVKLoginErrorHidesCookies(t *testing.T)    // SetVKSession вернул ошибку -> текст ошибки API и события журнала не содержат строку куки
```

  В `supervisor_test.go`: три новых метода без подключения возвращают ту же ошибку, что `Disconnect`.

- [ ] **Step 2: Run** `go test ./cmd/freeturn/`. Expected: ошибки компиляции и FAIL.

- [ ] **Step 3: Реализация.**
  - В `main.go` создать `vkLogin` с `run = func(ctx) { exe, _ := os.Executable(); return vklogin.Run(ctx, exe) }`, передать его в `apiDeps` и в `vkLoginWatcher`. `watcher.Update` вызывать в тех же трёх местах, где был `captcha.Update`.
  - `API.Connect`: после проверки `Missing`, если `p.Provider != "direct"` и `svc.Status().VKSession == false` — `eventVKLogin true`, `a.login.Do(context.Background())`, `eventVKLogin false`. Дальше `SetVKSession`, затем прежний путь.
  - Ошибки: `ErrCancelled` -> `codeVKLoginCancelled`; `ErrWebView2Missing` -> `codeWebView2Missing`; остальное -> `codeVKLoginFailed`, в журнал окна строка «окно входа в VK не открылось» без подробностей вывода.
  - Сообщения ошибок: «Без входа в VK подключиться нельзя», «Для входа в VK нужен WebView2 Runtime», «Окно входа в VK не открылось, подробности в журнале», «Сначала отключитесь».
  - Supervisor и `*ipc.Client` реализуют три метода `Service`.

- [ ] **Step 4: Run** `go build ./... && go vet ./... && go test ./cmd/freeturn/`. Expected: PASS.

- [ ] **Step 5: Commit** — `feat: вход в VK из окна FreeTurn`.

---

### Task 8: Интерфейс (TypeScript)

**Files:**
- Regenerate: `frontend/bindings/` (`npm run bindings` из `frontend`)
- Modify: `frontend/src/state.ts`, `frontend/src/strings.ts`, `frontend/src/screens/home.ts`, `frontend/src/screens/settings.ts`, `frontend/src/screens/apps.ts:131`, `frontend/src/screens/rules.ts:279`, `frontend/src/screens/queries.ts:124`, `frontend/src/style.css:493`
- Modify: `frontend/src/state.test.ts`, `frontend/src/screens/settings.test.ts`

**Interfaces:**
- Consumes: `API.VKLogin()`, `API.VKLogout()`, событие `vkLogin` (bool), коды `vk_login_cancelled`, `webview2_missing`, `vk_login_failed`, `vk_busy`, `Status.VKSession`, фаза `vk_login`, код ошибки `vk_login`.

- [ ] **Step 1: Падающие тесты.**
  - `state.test.ts`: `describeStatus({Phase:"vk_login"})` -> заголовок «Нужен вход в VK», пояснение «Войдите в VK в открывшемся окне», кнопка `disconnect`. `describeStatus({Phase:"error", Code:"vk_login"})` -> пояснение «Нужен вход в VK. Отключитесь, войдите в VK в настройках и подключитесь снова.» Тип `SettingsFlag` без `AdvancedCaptcha`; объект настроек, собранный из флага, не содержит `AdvancedCaptcha`.
  - `settings.test.ts`:
    - `VKSession:true`, фаза `idle` — текст «Вход выполнен», кнопка «Выйти из VK» активна;
    - фаза `connected` — та же кнопка неактивна;
    - `VKSession:false` — «Вход не выполнен» и «Войти в VK»;
    - переключателя «Продвинутое решение капчи» нет.

- [ ] **Step 2: Run** `cd frontend; npm test`. Expected: FAIL.

- [ ] **Step 3: Реализация.**
  - `strings.ts`:
    - `phases.vk_login = { title: "Нужен вход в VK", detail: "Войдите в VK в открывшемся окне" }`;
    - `errors.vk_login` — как в тесте;
    - тексты API-ошибок — четыре кода из Задачи 7;
    - `home.openVKLogin = "Открыть окно входа"`;
    - `settings.vkAccount = "Аккаунт VK"`, `vkSignedIn = "Вход выполнен"`, `vkSignedOut = "Вход не выполнен"`, `vkLogin = "Войти в VK"`, `vkLogout = "Выйти из VK"`;
    - удалить `captcha`, `captcha_failed`, `anon_blocked`, `no_captcha`, `openCaptcha`, `advancedCaptcha*`.
  - Главный экран:
    - кнопка `openVKLogin` (`API.VKLogin()`) видна в фазе `vk_login`;
    - пока событие `vkLogin` равно `true`, заголовок и пояснение — как у `phases.vk_login`.
  - Настройки: раздел «Аккаунт VK» вместо флага капчи.
  - Списки «живых» фаз: `captcha` заменяется на `vk_login`. Так же в `style.css`.
  - `state.ts`: `Status.VKSession: boolean`, без `CaptchaURL`.

- [ ] **Step 4: Run** `cd frontend; npm test; npm run build`. Expected: PASS; `rg -i captcha frontend/src` пусто.

- [ ] **Step 5: Commit** — `feat: вход в VK в интерфейсе`.

---

### Task 9: Заметки к версии и полная проверка

**Files:**
- Modify: `docs/release-notes.md`
- Modify: `README.md` (если упоминает капчу)

- [ ] **Step 1: Заметки.** Новый раздел `## Следующая версия` над `## 0.11.0`:
  - вход в VK вместо капчи: окно входа открывается само, когда нужно, а в настройках есть «Войти в VK» и «Выйти из VK»;
  - ядро free-turn-proxy 5.0.0;
  - удалены ручная капча и «Продвинутое решение капчи».

  Стиль — как у пунктов 0.11.0. `rg -i "капч" README.md docs/release-notes.md`: убрать упоминания капчи как текущей функции из README.

- [ ] **Step 2: Полная проверка.** Run: `go build ./... ; go vet ./... ; go test ./... ; cd frontend; npm test; npm run build`. Expected: всё PASS. Если `internal/dnsproxy` падает с `bind: An attempt was made to access a socket in a way forbidden`, перезапустить `go test -count=1 ./internal/dnsproxy` (известное поведение портов Windows) и записать это в отчёт.

- [ ] **Step 3: Ручная проверка на установленной службе** (сборка `build.ps1`, установка). Чек-лист из спеки, раздел 10:
  - подключение без сессии: окно -> вход -> соединение;
  - закрытие окна без входа: подключение не начинается;
  - перезапуск службы: подключение без окна;
  - «Выйти из VK»: следующее подключение снова просит вход;
  - `vk_session.json` удалён во время работы, затем переподключение: окно открывается само;
  - подключение под блокировкой kill switch с удалённой сессией: окно показывает подсказку «Отключитесь…»;
  - вход через VK ID стороннего сервиса доходит до конца.

  Невыполненные пункты перечислить в отчёте.

- [ ] **Step 4: Commit** — `docs: заметки о входе в VK и ядре 5.0.0`.
