package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vanbujhm/freeturn-windows/internal/ipc"
	"github.com/vanbujhm/freeturn-windows/internal/link"
	"github.com/vanbujhm/freeturn-windows/internal/model"
	"github.com/vanbujhm/freeturn-windows/internal/profile"
	"github.com/vanbujhm/freeturn-windows/internal/split"
	"github.com/vanbujhm/freeturn-windows/internal/vklogin"
	"github.com/vanbujhm/freeturn-windows/internal/wgconf"
)

// previewTTL - сколько живёт токен превью импорта.
const previewTTL = 10 * time.Minute

// Имена событий Wails.
const (
	eventStatus      = "status"
	eventLog         = "log"
	eventImport      = "import"
	eventServiceDown = "service-down"
	eventUpdate      = "update" // полезная нагрузка UpdateInfo: {Version, URL}
	// eventVKLogin - bool: окно входа в VK открыто (true) или закрыто (false).
	eventVKLogin = "vkLogin"
)

// Коды ошибок API. Интерфейс выбирает по ним текст, Message это запасной русский текст.
const (
	codeBadLink        = "bad_link"
	codeBadRule        = "bad_rule"
	codeBadConfig      = "bad_config"
	codeBadCallLink    = "bad_call_link"
	codeNoProfile      = "no_profile"
	codeIncomplete     = "incomplete"
	codePreviewExpired = "preview_expired"
	codeServiceDown    = "service_down"
	codeService        = "service"
	codeCorrupt        = "profiles_corrupt"
	codeStorage        = "storage"
	codeSettings       = "settings"
	codeBusy           = "busy"
	codeTooManyRules   = "too_many_rules"
	codeBadApp         = "bad_app"
	codeTooManyApps    = "too_many_apps"
	// Вход в VK перед подключением и из настроек.
	codeVKLoginCancelled = "vk_login_cancelled"
	codeWebView2Missing  = "webview2_missing"
	codeVKLoginFailed    = "vk_login_failed"
	codeVKBusy           = "vk_busy"
	// codeBadField: правка профиля отвергнута, в Fields одно поле, Message - причина.
	codeBadField = "bad_field"
)

// Error - ошибка метода API. Через MarshalError уходит в интерфейс как JSON, поэтому у полей
// есть теги. Секретов в ней нет: текст ошибок разбора ссылки и конфига заменяется на
// постоянный.
type Error struct {
	Code    string        `json:"code"`
	Message string        `json:"message"`
	Fields  []model.Field `json:"fields,omitempty"`
	cause   error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.cause }

func newError(code, msg string, cause error) *Error {
	return &Error{Code: code, Message: msg, cause: cause}
}

// Service - то, что окну нужно от службы. Реализует *ipc.Client и supervisor.
type Service interface {
	Connect(model.ConnectRequest) error
	Disconnect() error
	Status() (model.Status, error)
	Logs() ([]string, error)
	Probe(value string) ([]model.ProbeHop, error)
	Queries(since uint64) (model.QueryPage, error)
	ClearQueries() error
	SetVKSession(model.VKSession) error
	CancelVKAuth() error
	ClearVKSession() error
}

// ProfileView - профиль для интерфейса. Секретов (ключ обфускации, ссылка на звонок,
// конфиг WireGuard) здесь нет. Missing показывает, чего профилю не хватает.
type ProfileView struct {
	ID, Name, Peer, Provider, ClientID string
	GeneratedClientID                  bool
	Missing                            []model.Field
	// Параметры для формы «Изменить». Нули и пустые строки значат «по умолчанию».
	Transport, ObfProfile, DNSMode            string
	Threads, StreamsPerCred, ObfTimingMs, MTU int
	DNSServers                                []string
	// KeySet: ключ обфускации задан. Сам ключ интерфейс не получает.
	KeySet bool
}

// ProfileEdit - то, что меняет форма «Изменить». Пустой ObfKey оставляет прежний ключ.
// Провайдер, ClientID, ссылка на звонок и конфиг WireGuard этой правкой не меняются.
type ProfileEdit struct {
	Name, Peer, Transport, ObfProfile, ObfKey, DNSMode string
	Threads, StreamsPerCred, ObfTimingMs, MTU          int
	DNSServers                                         []string
}

// ImportPreview - то, что человек подтверждает перед сохранением профиля.
// GeneratedClientID непусто, если в ссылке не было cid и ID создан окном.
type ImportPreview struct {
	Token             string
	Name, Peer        string
	Missing           []model.Field
	GeneratedClientID string
}

type preview struct {
	profile model.Profile
	expires time.Time
	seq     uint64 // порядок создания: при переполнении вытесняется самое старое
}

const (
	// maxPreviews - сколько превью ждут подтверждения одновременно.
	maxPreviews = 16
	// maxRules - предел правил обхода в настройках.
	maxRules = 200
	// busyText - текст ошибки engine.ErrBusy. Через канал ошибка приходит текстом, а окно не
	// импортирует engine (тянет сетевые пакеты службы); совпадение держит тест.
	busyText = "engine: подключение уже идёт"
	// dialogCancelled - текст ошибки, которой Wails сообщает о закрытом диалоге выбора файла.
	dialogCancelled = "cancelled by user"
)

// apiDeps - всё внешнее, чем пользуется API. В тестах подменяется.
type apiDeps struct {
	Service  Service
	Store    *profile.Store
	Corrupt  bool // Open вернул ErrCorrupt
	Settings profile.Settings
	// SettingsReset: файл настроек не прочитан, взяты значения по умолчанию.
	SettingsReset bool
	SettingsPath  string
	// Emit шлёт событие окну. Может быть nil.
	Emit func(name string, data ...any)
	// SetAutostart включает и выключает запуск с Windows.
	SetAutostart func(bool) error
	// DesktopDir возвращает рабочий стол пользователя.
	DesktopDir func() (string, error)
	// PickFile открывает системный диалог выбора одного файла с фильтром. Пустая строка без
	// ошибки: человек закрыл диалог.
	PickFile func(title, filterName, pattern string) (string, error)
	Now      func() time.Time
	// VKLogin открывает окно входа в VK. Общий с наблюдателем запасного пути.
	VKLogin *vkLogin
}

// API - сервис, привязанный к интерфейсу. Все экспортируемые методы вызываются из окна.
type API struct {
	svc          Service
	store        *profile.Store
	settingsPath string
	emit         func(name string, data ...any)
	setAutostart func(bool) error
	desktopDir   func() (string, error)
	pickFile     func(title, filterName, pattern string) (string, error)
	now          func() time.Time
	login        *vkLogin

	// profMu сериализует цепочки «прочитать профиль, изменить, записать» и удаление.
	profMu sync.Mutex

	mu            sync.Mutex
	corrupt       bool
	settingsReset bool
	settings      profile.Settings
	previews      map[string]preview
	previewSeq    uint64
	pending       *ImportPreview
	update        *UpdateInfo
	// connected - настройки последнего успешного Connect: с ними сверяется проверка адреса.
	connected *model.Options

	// resuming: идёт подключение из onServiceUp. Оно может ждать окно входа в VK сколько
	// угодно, поэтому идёт в своей горутине, одно за раз; bg ждут тесты.
	resuming atomic.Bool
	bg       sync.WaitGroup
}

func newAPI(d apiDeps) *API {
	a := new(API)
	a.init(d)
	return a
}

// init заполняет API. Отдельно от newAPI, потому что main регистрирует сервис в Wails
// раньше, чем читает данные: второй экземпляр программы должен выйти, ничего не прочитав.
func (a *API) init(d apiDeps) {
	a.svc = d.Service
	a.store = d.Store
	a.corrupt = d.Corrupt
	a.settingsReset = d.SettingsReset
	a.settings = d.Settings
	a.settingsPath = d.SettingsPath
	a.emit = d.Emit
	a.setAutostart = d.SetAutostart
	a.desktopDir = d.DesktopDir
	a.pickFile = d.PickFile
	a.now = d.Now
	a.login = d.VKLogin
	a.previews = make(map[string]preview)
	if a.now == nil {
		a.now = time.Now
	}
	if a.emit == nil {
		a.emit = func(string, ...any) {}
	}
	if a.setAutostart == nil {
		a.setAutostart = func(bool) error { return nil }
	}
}

// SettingsReset сообщает, что файл настроек не прочитан и взяты значения по умолчанию.
// Признак снимается после первого успешного SaveSettings.
func (a *API) SettingsReset() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settingsReset
}

// ProfilesCorrupt сообщает, что файл профилей не прочитан и нужен ResetProfiles.
func (a *API) ProfilesCorrupt() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.corrupt
}

// ListProfiles возвращает профили без секретов.
func (a *API) ListProfiles() ([]ProfileView, error) {
	list := a.store.List()
	views := make([]ProfileView, len(list))
	for i, p := range list {
		views[i] = viewOf(p)
	}
	return views, nil
}

func viewOf(p model.Profile) ProfileView {
	missing := p.Missing()
	if missing == nil {
		missing = []model.Field{}
	}
	servers := p.DNSServers
	if servers == nil {
		servers = []string{}
	}
	return ProfileView{
		ID: p.ID, Name: p.Name, Peer: p.Peer, Provider: p.Provider,
		ClientID: p.ClientID, GeneratedClientID: p.GeneratedClientID,
		Missing:   missing,
		Transport: p.Transport, ObfProfile: p.ObfProfile, DNSMode: p.DNSMode,
		Threads: p.Threads, StreamsPerCred: p.StreamsPerCred, ObfTimingMs: p.ObfTimingMs, MTU: p.MTU,
		DNSServers: servers,
		KeySet:     p.ObfKey != "",
	}
}

// linkRefusals - отказы разбора ссылки. Текст ошибки разбора может цитировать части
// ссылки, поэтому человеку показывается только постоянная причина.
var linkRefusals = []error{link.ErrScheme, link.ErrPayload, link.ErrVersion, link.ErrRequired, link.ErrTCPMode}

func linkError(err error) *Error {
	// Причина недопустимого поля - постоянный текст без значения.
	var fe *link.FieldError
	if errors.As(err, &fe) {
		return newError(codeBadLink, fe.Err.Error(), err)
	}
	for _, known := range linkRefusals {
		if errors.Is(err, known) {
			return newError(codeBadLink, known.Error(), known)
		}
	}
	return newError(codeBadLink, "ссылка не разобрана", err)
}

// PreviewLink разбирает ссылку и возвращает превью. Профиль не сохраняется до ConfirmImport.
func (a *API) PreviewLink(raw string) (ImportPreview, error) {
	p, err := link.Parse(raw)
	if err != nil {
		return ImportPreview{}, linkError(err)
	}
	out := ImportPreview{Name: p.Name, Peer: p.Peer, Missing: p.Missing()}
	if out.Missing == nil {
		out.Missing = []model.Field{}
	}
	if strings.TrimSpace(p.ClientID) == "" {
		p.ClientID = link.NewClientID()
		p.GeneratedClientID = true
		out.GeneratedClientID = p.ClientID
	}
	token, err := newToken()
	if err != nil {
		return ImportPreview{}, newError(codeStorage, "не удалось создать токен импорта", err)
	}
	out.Token = token

	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	for t, pv := range a.previews {
		if !now.Before(pv.expires) {
			delete(a.previews, t)
		}
	}
	// Лишние превью вытесняются от старых к новым: токены нельзя копить без предела.
	for len(a.previews) >= maxPreviews {
		oldest, found := "", false
		for t, pv := range a.previews {
			if !found || pv.seq < a.previews[oldest].seq {
				oldest, found = t, true
			}
		}
		delete(a.previews, oldest)
	}
	a.previewSeq++
	a.previews[token] = preview{profile: p, expires: now.Add(previewTTL), seq: a.previewSeq}
	return out, nil
}

// ConfirmImport сохраняет профиль из превью. Токен одноразовый и живёт десять минут.
// Токен вынимается из таблицы под замком, поэтому два быстрых нажатия сохраняют один
// профиль. Если запись не удалась, токен возвращается: можно повторить после ResetProfiles.
func (a *API) ConfirmImport(token string) (ProfileView, error) {
	a.mu.Lock()
	pv, ok := a.previews[token]
	delete(a.previews, token)
	expired := ok && !a.now().Before(pv.expires)
	a.mu.Unlock()
	if !ok || expired {
		return ProfileView{}, newError(codePreviewExpired, "превью устарело, вставьте ссылку заново", nil)
	}
	saved, err := a.store.Save(pv.profile)
	if err != nil {
		a.mu.Lock()
		a.previews[token] = pv
		a.mu.Unlock()
		return ProfileView{}, storeError(err)
	}
	return viewOf(saved), nil
}

func storeError(err error) *Error {
	if errors.Is(err, profile.ErrCorrupt) {
		return newError(codeCorrupt, "файл профилей повреждён, импортируйте профили заново", err)
	}
	return newError(codeStorage, "не удалось записать профили", err)
}

// PendingImport отдаёт превью ссылки, пришедшей при запуске, и забывает его. Окно
// вызывает метод при загрузке: событие import могло уйти раньше, чем интерфейс подписался.
func (a *API) PendingImport() *ImportPreview {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.pending
	a.pending = nil
	if p == nil {
		return nil
	}
	// Токен уже подтверждён, вытеснен или устарел: показывать нечего.
	if pv, ok := a.previews[p.Token]; !ok || !a.now().Before(pv.expires) {
		return nil
	}
	return p
}

// UpdateInfo - найденная новая версия. Тот же вид уходит в событие update.
type UpdateInfo struct{ Version, URL string }

// PendingUpdate отдаёт последнюю найденную новую версию или nil. Окно вызывает метод при
// загрузке: событие update могло уйти раньше, чем интерфейс подписался. Значение не
// забывается, повторный вызов вернёт то же.
func (a *API) PendingUpdate() (*UpdateInfo, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.update == nil {
		return nil, nil
	}
	u := *a.update
	return &u, nil
}

// setUpdate запоминает найденную версию и сообщает окну событием update.
func (a *API) setUpdate(u UpdateInfo) {
	a.mu.Lock()
	a.update = &u
	a.mu.Unlock()
	a.emit(eventUpdate, u)
}

// handleLink разбирает ссылку, полученную при запуске программы, и сообщает окну.
func (a *API) handleLink(raw string) error {
	pv, err := a.PreviewLink(raw)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.pending = &pv
	a.mu.Unlock()
	a.emit(eventImport, pv)
	return nil
}

// updateProfile читает профиль, применяет изменение и сохраняет. Замок держится на всей
// цепочке: два параллельных изменения одного профиля не затирают друг друга, а удаление
// не воскрешает профиль.
func (a *API) updateProfile(id string, change func(*model.Profile) *Error) error {
	a.profMu.Lock()
	defer a.profMu.Unlock()
	p, ok := a.store.Get(id)
	if !ok {
		return newError(codeNoProfile, "профиль не найден", nil)
	}
	if e := change(&p); e != nil {
		return e
	}
	if _, err := a.store.Save(p); err != nil {
		return storeError(err)
	}
	return nil
}

// SetCallLink задаёт или заменяет ссылку на звонок.
func (a *API) SetCallLink(id, callLink string) error {
	callLink = strings.TrimSpace(callLink)
	return a.updateProfile(id, func(p *model.Profile) *Error {
		if callLink == "" {
			return newError(codeBadCallLink, "ссылка на звонок пуста", nil)
		}
		p.CallLink = callLink
		return nil
	})
}

// SetWGConfig задаёт конфиг WireGuard. Разбор нужен, чтобы отказать сразу, а не при
// подключении. Текст ошибки разбора цитирует строки конфига, поэтому он не показывается.
func (a *API) SetWGConfig(id, text string) error {
	return a.updateProfile(id, func(p *model.Profile) *Error {
		// Та же функция, что у engine: окно отказывает ровно тому, что отвергнет служба.
		if _, err := wgconf.ParseForTunnel(text, p.MTU); err != nil {
			if errors.Is(err, wgconf.ErrPeerCount) {
				return newError(codeBadConfig, "в конфиге должен быть ровно один пир", nil)
			}
			return newError(codeBadConfig, "конфиг WireGuard не разобран: проверьте, что вставлен весь файл", nil)
		}
		p.WGConfig = text
		return nil
	})
}

// UpdateProfile меняет параметры сохранённого профиля. Проверка та же, что у импорта по
// ссылке (link.Validate), поэтому правка не сохранит то, что ядро отвергнет при подключении.
// Идущее подключение правка не трогает: служба получит профиль при следующем Connect.
func (a *API) UpdateProfile(id string, e ProfileEdit) error {
	return a.updateProfile(id, func(p *model.Profile) *Error {
		next := *p
		next.Name = strings.TrimSpace(e.Name)
		next.Peer = strings.TrimSpace(e.Peer)
		if next.Name == "" {
			next.Name = next.Peer
		}
		next.Transport = strings.TrimSpace(e.Transport)
		next.Threads = e.Threads
		next.StreamsPerCred = e.StreamsPerCred
		next.ObfProfile = strings.TrimSpace(e.ObfProfile)
		if next.ObfProfile == "" {
			next.ObfProfile = "none"
		}
		// Пустой ключ оставляет прежний, в том числе при none: обфускацию можно выключить и
		// включить обратно, не вводя ключ заново.
		if key := strings.TrimSpace(e.ObfKey); key != "" {
			next.ObfKey = strings.ToLower(key)
		}
		next.ObfTimingMs = e.ObfTimingMs
		next.DNSMode = strings.TrimSpace(e.DNSMode)
		next.DNSServers = nil
		for _, s := range e.DNSServers {
			if s = strings.TrimSpace(s); s != "" {
				next.DNSServers = append(next.DNSServers, s)
			}
		}
		next.MTU = e.MTU

		if err := link.Validate(next); err != nil {
			var fe *link.FieldError
			if !errors.As(err, &fe) {
				return newError(codeBadField, "значение не подошло", nil)
			}
			msg := fe.Err.Error()
			if fe.Field == model.FieldProvider {
				msg = "провайдер профиля не поддерживается, импортируйте профиль заново"
			}
			return &Error{Code: codeBadField, Message: msg, Fields: []model.Field{fe.Field}}
		}
		// Конфиг без MTU работает только с MTU профиля: та же проверка, что у SetWGConfig.
		if next.WGConfig != "" && next.MTU != p.MTU {
			if _, err := wgconf.ParseForTunnel(next.WGConfig, next.MTU); err != nil {
				return &Error{Code: codeBadField, Message: "в конфиге WireGuard нет MTU, задайте его здесь",
					Fields: []model.Field{model.FieldMTU}}
			}
		}
		*p = next
		return nil
	})
}

// DeleteProfile удаляет профиль и забывает его как последний.
func (a *API) DeleteProfile(id string) error {
	a.profMu.Lock()
	err := a.store.Delete(id)
	a.profMu.Unlock()
	if err != nil {
		return storeError(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.settings.LastProfileID == id {
		a.settings.LastProfileID = ""
		if err := profile.SaveSettings(a.settingsPath, a.settings); err != nil {
			return newError(codeSettings, "не удалось записать настройки", err)
		}
	}
	return nil
}

// ResetProfiles убирает повреждённый файл профилей в сторону и возвращает возможность записи.
func (a *API) ResetProfiles() error {
	if err := a.store.Reset(); err != nil {
		return storeError(err)
	}
	a.mu.Lock()
	a.corrupt = false
	a.mu.Unlock()
	return nil
}

// serviceError переводит ошибку канала в ошибку API. Текст службы наружу не идёт: engine
// отдаёт из Connect только ErrBusy, всё остальное получает постоянный код и сообщение.
func serviceError(err error) *Error {
	switch {
	case errors.Is(err, ipc.ErrClosed), errors.Is(err, ipc.ErrTimeout), errors.Is(err, errNoService):
		return newError(codeServiceDown, "служба FreeTurn недоступна", err)
	case err.Error() == busyText:
		return newError(codeBusy, "подключение уже идёт, подождите", nil)
	default:
		return newError(codeService, "служба отклонила запрос, подробности в журнале", nil)
	}
}

// errText возвращает постоянный текст ошибки API для строки журнала окна. Текст
// посторонних ошибок (системных, с путями) в журнал не попадает.
func errText(err error) string {
	var ae *Error
	if errors.As(err, &ae) {
		return ae.Message
	}
	return "ошибка"
}

// Connect отправляет службе профиль и настройки. Неполный профиль службе не отправляется.
// Профилю VK без сохранённой сессии сначала нужен вход.
func (a *API) Connect(id string) error {
	return a.connect(id, true)
}

// connect - Connect; preLogin=false пропускает вход перед подключением (восстановление
// профиля после перезапуска службы).
func (a *API) connect(id string, preLogin bool) error {
	p, ok := a.store.Get(id)
	if !ok {
		return newError(codeNoProfile, "профиль не найден", nil)
	}
	if missing := p.Missing(); len(missing) > 0 {
		e := newError(codeIncomplete, "в профиле не хватает данных для подключения", nil)
		e.Fields = missing
		return e
	}
	// Профилю VK нужна сессия: без неё ядро ждало бы входа уже посреди подключения.
	if preLogin && p.Provider != "direct" {
		st, err := a.svc.Status()
		if err != nil {
			return serviceError(err)
		}
		if !st.VKSession {
			if err := a.signIn(); err != nil {
				return err
			}
		}
	}
	a.mu.Lock()
	opts := a.settings.Options
	a.mu.Unlock()
	opts.Rules = append([]model.Rule(nil), opts.Rules...)
	opts.Apps = append([]model.AppRule(nil), opts.Apps...)

	if err := a.svc.Connect(model.ConnectRequest{Profile: p, Options: opts}); err != nil {
		return serviceError(err)
	}
	a.mu.Lock()
	a.connected = &opts
	a.mu.Unlock()
	a.remember(id)
	return nil
}

// remember запоминает профиль последнего подключения. Подключение уже прошло, поэтому
// сбой записи не делает его ошибкой, а уходит в журнал окна.
func (a *API) remember(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.settings.LastProfileID == id {
		return
	}
	next := a.settings
	next.LastProfileID = id
	if err := profile.SaveSettings(a.settingsPath, next); err != nil {
		a.emit(eventLog, "не удалось запомнить профиль последнего подключения")
		return
	}
	a.settings = next
}

// VKLogin открывает окно входа в VK и передаёт куки службе. Подключение не начинает. Если
// окно уже открыто (подключение или запасной путь), ждёт его.
func (a *API) VKLogin() error {
	return a.signIn()
}

// VKLogout просит службу забыть сессию VK. Посреди подключения отказывает: служба сразу
// снова потребовала бы вход.
func (a *API) VKLogout() error {
	st, err := a.svc.Status()
	if err != nil {
		return serviceError(err)
	}
	if st.Phase != model.PhaseIdle && st.Phase != model.PhaseError {
		return newError(codeVKBusy, "Сначала отключитесь", nil)
	}
	if err := a.svc.ClearVKSession(); err != nil {
		return serviceError(err)
	}
	return nil
}

// signIn ждёт окно входа и отдаёт куки службе. Куки не попадают ни в ошибки, ни в события:
// ошибка службы заменяется постоянным текстом.
func (a *API) signIn() error {
	if a.login == nil {
		return a.loginError(errors.New("окно входа в VK не настроено"))
	}
	a.emit(eventVKLogin, true)
	res, err := a.login.Do(context.Background())
	a.emit(eventVKLogin, false)
	if err != nil {
		return a.loginError(err)
	}
	if err := a.svc.SetVKSession(model.VKSession{Cookies: res.Cookies, UserAgent: res.UserAgent}); err != nil {
		return serviceError(err)
	}
	return nil
}

// loginError переводит ошибку окна входа в ошибку API. Окно, закрытое через Stop (фаза
// ушла из vk_login), считается входом, который не состоялся.
func (a *API) loginError(err error) *Error {
	switch {
	case errors.Is(err, vklogin.ErrCancelled), errors.Is(err, context.Canceled):
		return newError(codeVKLoginCancelled, "Без входа в VK подключиться нельзя", nil)
	case errors.Is(err, vklogin.ErrWebView2Missing):
		return newError(codeWebView2Missing, "Для входа в VK нужен WebView2 Runtime", nil)
	default:
		// Текст ошибки может цитировать вывод окна входа, в журнал идёт постоянная строка.
		a.emit(eventLog, logVKLoginFailed)
		return newError(codeVKLoginFailed, "Окно входа в VK не открылось, подробности в журнале", nil)
	}
}

// Disconnect просит службу отключить туннель.
func (a *API) Disconnect() error {
	if err := a.svc.Disconnect(); err != nil {
		return serviceError(err)
	}
	return nil
}

// Status возвращает состояние службы. Если службы нет, это не ошибка вызова, а состояние:
// Phase error с кодом service_down, как его показывает интерфейс.
func (a *API) Status() (model.Status, error) {
	st, err := a.svc.Status()
	if err != nil {
		return model.Status{Phase: model.PhaseError, Code: model.ErrServiceDown}, nil
	}
	return st, nil
}

// Settings возвращает настройки.
func (a *API) Settings() profile.Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.settings
	s.Options.Rules = append([]model.Rule(nil), s.Options.Rules...)
	s.Options.Apps = append([]model.AppRule(nil), s.Options.Apps...)
	return s
}

// SaveSettings записывает настройки. LastProfileID интерфейс менять не может: его ведёт
// Connect. Запуск с Windows применяется сразу, при сбое записи прежнее значение возвращается.
func (a *API) SaveSettings(s profile.Settings) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	cur := a.settings
	s.LastProfileID = cur.LastProfileID
	// Окну не доверяем: правила пересобираются из значений, в службу уходит только то, что
	// прошло разбор.
	rules, rerr := sanitizeRules(s.Options.Rules)
	if rerr != nil {
		return rerr
	}
	s.Options.Rules = rules
	apps, aerr := sanitizeApps(s.Options.Apps)
	if aerr != nil {
		return aerr
	}
	s.Options.Apps = apps
	// Незнакомый режим служба поняла бы как обход, окно показало бы иначе.
	if s.Options.SplitMode != model.SplitOnly {
		s.Options.SplitMode = model.SplitBypass
	}

	if s.Autostart != cur.Autostart {
		if err := a.setAutostart(s.Autostart); err != nil {
			return newError(codeSettings, "не удалось изменить запуск с Windows", err)
		}
	}
	if err := profile.SaveSettings(a.settingsPath, s); err != nil {
		if s.Autostart != cur.Autostart {
			_ = a.setAutostart(cur.Autostart)
		}
		return newError(codeSettings, "не удалось записать настройки", err)
	}
	a.settings = s
	a.settingsReset = false
	return nil
}

// sanitizeRules пересобирает правила через split.Classify (вид берётся по значению, не по
// полю Kind), чистит комментарий, сохраняет выключатель, убирает повторы по виду и значению и отказывает при неверном значении или более maxRules правилах.
func sanitizeRules(in []model.Rule) ([]model.Rule, *Error) {
	out := make([]model.Rule, 0, len(in))
	seen := make(map[model.Rule]bool, len(in))
	for _, r := range in {
		c, err := split.Classify(r.Value)
		if err != nil {
			return nil, newError(codeBadRule, err.Error(), err)
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		c.Comment = split.CleanComment(r.Comment)
		c.Off = r.Off
		out = append(out, c)
	}
	if len(out) > maxRules {
		return nil, newError(codeTooManyRules, "слишком много правил обхода: не больше 200", nil)
	}
	return out, nil
}

// sanitizeApps проверяет список программ через split.CleanApps и переводит ошибку в код окна.
func sanitizeApps(in []model.AppRule) ([]model.AppRule, *Error) {
	out, err := split.CleanApps(in)
	switch {
	case errors.Is(err, split.ErrTooManyApps):
		return nil, newError(codeTooManyApps, err.Error(), err)
	case err != nil:
		return nil, newError(codeBadApp, err.Error(), err)
	}
	return out, nil
}

// PickApp открывает выбор программы и возвращает чистый путь к ней. Пустая строка: человек
// закрыл диалог. В настройки путь попадает только через SaveSettings.
func (a *API) PickApp() (string, error) {
	if a.pickFile == nil {
		return "", newError(codeSettings, "не удалось открыть выбор файла", nil)
	}
	path, err := a.pickFile("Выберите программу", "Программы", "*.exe")
	// Wails v3 на Windows сообщает о закрытом диалоге ошибкой cfd.ErrorCancelled. Пакет
	// внутренний, поэтому сравнивается текст.
	if err != nil && err.Error() == dialogCancelled {
		return "", nil
	}
	if err != nil {
		return "", newError(codeSettings, "не удалось открыть выбор файла", err)
	}
	if path == "" {
		return "", nil
	}
	apps, aerr := sanitizeApps([]model.AppRule{{Path: path}})
	if aerr != nil {
		return "", aerr
	}
	return apps[0].Path, nil
}

// ClassifyRule определяет вид правила обхода по вводу человека.
func (a *API) ClassifyRule(value string) (model.Rule, error) {
	r, err := split.Classify(value)
	if err != nil {
		return model.Rule{}, newError(codeBadRule, err.Error(), err)
	}
	return r, nil
}

// CheckHop - один адрес проверки: куда он должен идти по правилам и куда идёт сейчас.
type CheckHop struct {
	Addr   string
	Expect split.Verdict
	Match  model.Rule
	Via    model.Via
	// Local и Outside повторяют ProbeHop: адрес в подключённой подсети или вне AllowedIPs.
	Local, Outside bool
	// Reason объясняет расхождение: "", "local_network", "outside_allowed", "rules_changed",
	// "new_address", "other_route", "route_error".
	Reason string
}

// CheckResult - ответ проверки адреса.
type CheckResult struct {
	Rules      split.Explanation // по сохранённым настройкам, без адресов
	Live       bool              // служба ответила, блок «Сейчас» показывается
	Unresolved bool              // Live, ввод это домен, адресов нет
	Hops       []CheckHop
}

// CheckAddress сопоставляет адрес или домен с правилами и, если туннель подключён, с
// маршрутами Windows. Отказ службы не ошибка: тогда блока «Сейчас» нет.
func (a *API) CheckAddress(value string) (CheckResult, error) {
	a.mu.Lock()
	opts := a.settings.Options
	opts.Rules = append([]model.Rule(nil), opts.Rules...)
	connected := a.connected
	a.mu.Unlock()

	ex, err := split.Explain(opts, value, nil)
	if err != nil {
		return CheckResult{}, newError(codeBadRule, err.Error(), err)
	}
	res := CheckResult{Rules: ex}
	hops, err := a.svc.Probe(value)
	if err != nil {
		return res, nil
	}
	res.Live = true
	res.Unresolved = ex.Input.Kind == model.RuleDomain && len(hops) == 0
	// Адреса домена известны: верхний блок сверяет и их, иначе он противоречил бы строкам
	// адресов при правиле подсети.
	if ex.Input.Kind == model.RuleDomain && len(hops) > 0 {
		all := make([]netip.Addr, 0, len(hops))
		for _, h := range hops {
			all = append(all, h.Addr)
		}
		if withAddrs, err := split.Explain(opts, value, all); err == nil {
			res.Rules = withAddrs
		}
	}
	for _, h := range hops {
		one := []netip.Addr{h.Addr}
		now, _ := split.Explain(opts, value, one)
		ch := CheckHop{Addr: h.Addr.String(), Expect: now.Verdict, Match: now.Match.Rule, Via: h.Via, Local: h.Local, Outside: h.Outside}
		ch.Reason = mismatch(ch, connected, value, one)
		res.Hops = append(res.Hops, ch)
	}
	return res, nil
}

// mismatch подбирает причину, по которой маршрут адреса расходится с правилами.
func mismatch(h CheckHop, connected *model.Options, value string, addr []netip.Addr) string {
	switch {
	case h.Via == "":
		return "route_error"
	case h.Via == model.ViaOther:
		return "other_route"
	case string(h.Via) == string(h.Expect):
		return ""
	case h.Via == model.ViaDirect && h.Local:
		return "local_network"
	case h.Via == model.ViaDirect && h.Outside:
		return "outside_allowed"
	}
	if connected != nil {
		if was, err := split.Explain(*connected, value, addr); err == nil && was.Verdict != h.Expect {
			return "rules_changed"
		}
	}
	if h.Match.Kind == model.RuleDomain {
		return "new_address"
	}
	return "other_route"
}

// Logs возвращает журнал службы.
func (a *API) Logs() ([]string, error) {
	lines, err := a.svc.Logs()
	if err != nil {
		return nil, serviceError(err)
	}
	return lines, nil
}

// SaveDiagnostics выгружает журнал службы на рабочий стол и возвращает путь к файлу.
// Строки уже замаскированы службой.
func (a *API) SaveDiagnostics() (string, error) {
	lines, err := a.svc.Logs()
	if err != nil {
		return "", serviceError(err)
	}
	dir, err := a.desktopDir()
	if err != nil {
		return "", newError(codeStorage, "не найден рабочий стол", err)
	}
	name := "freeturn-diagnostics-" + a.now().Format("2006-01-02") + ".txt"
	path := filepath.Join(dir, name)
	text := strings.Join(lines, "\r\n") + "\r\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return "", newError(codeStorage, "не удалось записать файл диагностики", err)
	}
	return path, nil
}

// Queries отдаёт записи журнала DNS-запросов службы с номером больше since. Журнал живёт
// только в памяти службы и в диагностику не попадает.
func (a *API) Queries(since uint64) (model.QueryPage, error) {
	page, err := a.svc.Queries(since)
	if err != nil {
		return model.QueryPage{}, serviceError(err)
	}
	return page, nil
}

// ClearQueries очищает журнал DNS-запросов службы.
func (a *API) ClearQueries() error {
	if err := a.svc.ClearQueries(); err != nil {
		return serviceError(err)
	}
	return nil
}

// onServiceUp вызывается при каждом (пере)подключении к каналу службы. Если служба
// перезапустилась и ждёт профиль, окно отправляет последний заново. Иначе при первом
// подключении после запуска программы выполняется «подключение при запуске».
//
// Вызов идёт из горутины supervisor, которая следит за каналом, поэтому подключение
// уходит в свою горутину: окно входа в VK может ждать человека сколько угодно. Профиль
// после перезапуска службы отправляется без входа: блокировка kill switch может уже стоять,
// а без сессии ядро само перейдёт в vk_login, и окно откроет запасной путь. Подключение при
// запуске - просьба человека, сеть ещё не заблокирована, поэтому вход идёт заранее.
func (a *API) onServiceUp(st model.Status, first bool) {
	a.emit(eventStatus, st)
	a.mu.Lock()
	id := a.settings.LastProfileID
	onLaunch := a.settings.ConnectOnLaunch
	a.mu.Unlock()
	if id == "" {
		return
	}
	var preLogin bool
	switch {
	case st.AwaitingProfile:
	case first && onLaunch && st.Phase == model.PhaseIdle:
		preLogin = true
	default:
		return
	}
	if !a.resuming.CompareAndSwap(false, true) {
		return // прошлое автоматическое подключение ещё ждёт
	}
	a.bg.Add(1)
	go func() {
		defer a.bg.Done()
		defer a.resuming.Store(false)
		if err := a.connect(id, preLogin); err != nil {
			a.emit(eventLog, "не удалось подключиться автоматически: "+errText(err))
		}
	}()
}

func newToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
