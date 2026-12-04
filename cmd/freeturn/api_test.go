package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vanbujhm/freeturn-windows/internal/engine"
	"github.com/vanbujhm/freeturn-windows/internal/ipc"
	"github.com/vanbujhm/freeturn-windows/internal/link"
	"github.com/vanbujhm/freeturn-windows/internal/model"
	"github.com/vanbujhm/freeturn-windows/internal/profile"
	"github.com/vanbujhm/freeturn-windows/internal/split"
	"github.com/vanbujhm/freeturn-windows/internal/vklogin"
)

// Ключи в тестах только сгенерированные: base64 от 32 одинаковых байт.
var (
	testKey      = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	testObfKey   = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("o", 32)))
	testCallLink = "https://example.test/call/FAKE-CALL-LINK"
	testWGConfig = "[Interface]\nPrivateKey = " + testKey + "\nAddress = 203.0.113.2/32\n\n" +
		"[Peer]\nPublicKey = " + testKey + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.1:51820\n"
	hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// fakeService записывает вызовы и возвращает заданные ответы.
type fakeService struct {
	mu          sync.Mutex
	connects    []model.ConnectRequest
	connectErr  error
	disconnects int
	status      model.Status
	statusErr   error
	logs        []string
	hops        []model.ProbeHop
	probeErr    error
	probed      []string
	page        model.QueryPage
	queriesErr  error
	since       []uint64
	cleared     int
	// Сессия VK: переданные куки, ответы и общий порядок вызовов (calls).
	vkSessions []model.VKSession
	setVKErr   error
	vkCancels  int
	vkClears   int
	calls      []string
}

// note записывает вызов в общий порядок.
func (f *fakeService) note(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeService) SetVKSession(v model.VKSession) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "set")
	f.vkSessions = append(f.vkSessions, v)
	return f.setVKErr
}

func (f *fakeService) CancelVKAuth() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "cancel")
	f.vkCancels++
	return nil
}

func (f *fakeService) ClearVKSession() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "clear")
	f.vkClears++
	return nil
}

func (f *fakeService) Queries(since uint64) (model.QueryPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.since = append(f.since, since)
	return f.page, f.queriesErr
}

func (f *fakeService) ClearQueries() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleared++
	return f.queriesErr
}

func (f *fakeService) Probe(value string) ([]model.ProbeHop, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probed = append(f.probed, value)
	return f.hops, f.probeErr
}

func (f *fakeService) Connect(r model.ConnectRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "connect")
	f.connects = append(f.connects, r)
	return f.connectErr
}

func (f *fakeService) Disconnect() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.disconnects++
	return nil
}

func (f *fakeService) Status() (model.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status, f.statusErr
}

func (f *fakeService) Logs() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.logs, f.statusErr
}

func (f *fakeService) connectCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.connects)
}

type emitted struct {
	name string
	data []any
}

type testEnv struct {
	api      *API
	svc      *fakeService
	store    *profile.Store
	dir      string
	now      time.Time
	events   *[]emitted
	autostar *[]bool
	// pickPath и pickErr - ответ диалога выбора файла, picked - аргументы его вызовов.
	pickPath string
	pickErr  error
	picked   [][3]string
	// loginResult и loginErr - ответ окна входа в VK, logins - число запусков окна.
	loginResult vklogin.Result
	loginErr    error
	logins      int
	// loginWait, если задан, держит окно входа открытым, пока не вернёт; ошибка - ответ окна.
	loginWait func(ctx context.Context) error
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	store, err := profile.Open(filepath.Join(dir, "profiles.dat"))
	if err != nil {
		t.Fatal(err)
	}
	env := &testEnv{
		// Сессия VK по умолчанию есть: окно входа открывают только тесты входа.
		svc: &fakeService{status: model.Status{VKSession: true}}, store: store, dir: dir,
		now:      time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC),
		events:   new([]emitted),
		autostar: new([]bool),
	}
	env.api = newAPI(apiDeps{
		Service:      env.svc,
		Store:        store,
		Settings:     profile.Settings{Autostart: true},
		SettingsPath: filepath.Join(dir, "settings.json"),
		Emit: func(name string, data ...any) {
			*env.events = append(*env.events, emitted{name, data})
		},
		SetAutostart: func(on bool) error { *env.autostar = append(*env.autostar, on); return nil },
		DesktopDir:   func() (string, error) { return dir, nil },
		Now:          func() time.Time { return env.now },
		PickFile: func(title, filterName, pattern string) (string, error) {
			env.picked = append(env.picked, [3]string{title, filterName, pattern})
			return env.pickPath, env.pickErr
		},
		// Окно входа в VK без процесса: ответ задаёт тест.
		VKLogin: newVKLogin(func(ctx context.Context) (vklogin.Result, error) {
			env.svc.note("run")
			env.svc.mu.Lock()
			env.logins++
			env.svc.mu.Unlock()
			if env.loginWait != nil {
				if err := env.loginWait(ctx); err != nil {
					return vklogin.Result{}, err
				}
			}
			return env.loginResult, env.loginErr
		}),
	})
	return env
}

// encodeLink собирает синтетическую ссылку, как это делает приложение-источник.
func encodeLink(t *testing.T, extra map[string]any) string {
	t.Helper()
	m := map[string]any{"v": 1, "provider": "vk", "peer": "203.0.113.5:56000", "key": testObfKey}
	for k, v := range extra {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return "freeturn://" + base64.RawURLEncoding.EncodeToString(b)
}

// importProfile проводит ссылку через превью и подтверждение.
func (e *testEnv) importProfile(t *testing.T, extra map[string]any) ProfileView {
	t.Helper()
	pv, err := e.api.PreviewLink(encodeLink(t, extra))
	if err != nil {
		t.Fatal(err)
	}
	v, err := e.api.ConfirmImport(pv.Token)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// complete делает профиль пригодным для подключения.
func (e *testEnv) complete(t *testing.T, id string) {
	t.Helper()
	if err := e.api.SetCallLink(id, testCallLink); err != nil {
		t.Fatal(err)
	}
	if err := e.api.SetWGConfig(id, testWGConfig); err != nil {
		t.Fatal(err)
	}
}

func apiCode(t *testing.T, err error) string {
	t.Helper()
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("ожидалась *Error, получили %v", err)
	}
	return ae.Code
}

func TestPreviewDoesNotSave(t *testing.T) {
	e := newEnv(t)
	if _, err := e.api.PreviewLink(encodeLink(t, nil)); err != nil {
		t.Fatal(err)
	}
	list, err := e.api.ListProfiles()
	if err != nil || len(list) != 0 {
		t.Fatalf("после превью профили: %v, %v", list, err)
	}
	if got := e.store.List(); len(got) != 0 {
		t.Fatalf("превью записало профиль в хранилище: %v", got)
	}
}

func TestConfirmImportSaves(t *testing.T) {
	e := newEnv(t)
	pv, err := e.api.PreviewLink(encodeLink(t, map[string]any{"name": "Дом"}))
	if err != nil {
		t.Fatal(err)
	}
	if pv.Name != "Дом" || pv.Peer != "203.0.113.5:56000" {
		t.Fatalf("превью: %+v", pv)
	}
	v, err := e.api.ConfirmImport(pv.Token)
	if err != nil {
		t.Fatal(err)
	}
	if v.ID == "" || v.Name != "Дом" {
		t.Fatalf("профиль: %+v", v)
	}
	list, _ := e.api.ListProfiles()
	if len(list) != 1 || list[0].ID != v.ID {
		t.Fatalf("список: %+v", list)
	}
	if _, err := e.api.ConfirmImport(pv.Token); apiCode(t, err) != codePreviewExpired {
		t.Fatalf("повторный токен принят: %v", err)
	}
	if list, _ := e.api.ListProfiles(); len(list) != 1 {
		t.Fatalf("повторный токен добавил профиль: %+v", list)
	}
}

func TestPreviewTokenExpires(t *testing.T) {
	e := newEnv(t)
	pv, err := e.api.PreviewLink(encodeLink(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(previewTTL)
	if _, err := e.api.ConfirmImport(pv.Token); apiCode(t, err) != codePreviewExpired {
		t.Fatalf("токен старше десяти минут принят: %v", err)
	}
	if list, _ := e.api.ListProfiles(); len(list) != 0 {
		t.Fatalf("устаревшее превью сохранило профиль: %+v", list)
	}
	if _, err := e.api.ConfirmImport("нет-такого"); apiCode(t, err) != codePreviewExpired {
		t.Fatalf("неизвестный токен принят: %v", err)
	}
}

func TestPreviewGeneratesClientID(t *testing.T) {
	e := newEnv(t)
	pv, err := e.api.PreviewLink(encodeLink(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if !hex32.MatchString(pv.GeneratedClientID) {
		t.Fatalf("GeneratedClientID %q не 32 hex", pv.GeneratedClientID)
	}
	v, err := e.api.ConfirmImport(pv.Token)
	if err != nil {
		t.Fatal(err)
	}
	if v.ClientID != pv.GeneratedClientID || !v.GeneratedClientID {
		t.Fatalf("профиль %+v не хранит созданный ID %q", v, pv.GeneratedClientID)
	}

	own := e.importProfile(t, map[string]any{"cid": "0123456789abcdef"})
	if own.ClientID != "0123456789abcdef" || own.GeneratedClientID {
		t.Fatalf("ID из ссылки заменён: %+v", own)
	}
	pv2, _ := e.api.PreviewLink(encodeLink(t, map[string]any{"cid": "0123456789abcdef"}))
	if pv2.GeneratedClientID != "" {
		t.Fatalf("для ссылки с cid создан ID %q", pv2.GeneratedClientID)
	}
}

func TestViewsHaveNoSecrets(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	pv, _ := e.api.PreviewLink(encodeLink(t, nil))

	list, err := e.api.ListProfiles()
	if err != nil || len(list) != 1 {
		t.Fatalf("список: %v, %v", list, err)
	}
	for _, payload := range []any{list, pv} {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{testObfKey, testCallLink, testKey, "ObfKey", "CallLink", "WGConfig", "PrivateKey"} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("в JSON для интерфейса есть %q: %s", secret, raw)
			}
		}
	}
	if len(list[0].Missing) != 0 {
		t.Fatalf("у полного профиля Missing = %v", list[0].Missing)
	}
}

func TestMissingListedForIncompleteProfile(t *testing.T) {
	e := newEnv(t)
	pv, _ := e.api.PreviewLink(encodeLink(t, nil))
	want := []model.Field{model.FieldCallLink, model.FieldWGConfig}
	if !slices.Equal(pv.Missing, want) {
		t.Fatalf("Missing превью %v", pv.Missing)
	}
	v, _ := e.api.ConfirmImport(pv.Token)
	if !slices.Equal(v.Missing, want) {
		t.Fatalf("Missing профиля %v", v.Missing)
	}
}

func TestSetWGConfigRejectsGarbage(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	err := e.api.SetWGConfig(v.ID, "это не конфиг\nPrivateKey = "+testKey)
	if apiCode(t, err) != codeBadConfig {
		t.Fatalf("мусор принят: %v", err)
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatalf("текст ошибки цитирует конфиг: %v", err)
	}
	two := testWGConfig + "\n[Peer]\nPublicKey = " + testKey + "\nAllowedIPs = 10.0.0.0/8\n"
	if apiCode(t, e.api.SetWGConfig(v.ID, two)) != codeBadConfig {
		t.Fatal("конфиг с двумя пирами принят")
	}
	if got, _ := e.store.Get(v.ID); got.WGConfig != "" {
		t.Fatal("отвергнутый конфиг сохранён")
	}
}

func TestConnectRejectsIncomplete(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	if err := e.api.SetCallLink(v.ID, testCallLink); err != nil {
		t.Fatal(err)
	}
	err := e.api.Connect(v.ID)
	var ae *Error
	if !errors.As(err, &ae) || ae.Code != codeIncomplete || !slices.Equal(ae.Fields, []model.Field{model.FieldWGConfig}) {
		t.Fatalf("ожидалась ошибка с FieldWGConfig, получили %v", err)
	}
	if n := e.svc.connectCount(); n != 0 {
		t.Fatalf("служба получила неполный профиль (%d вызовов)", n)
	}
	if apiCode(t, e.api.Connect("нет-такого")) != codeNoProfile {
		t.Fatal("неизвестный профиль не отвергнут")
	}
}

func TestConnectSendsOptions(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	rules := []model.Rule{{Kind: model.RuleDomain, Value: "example.test"}, {Kind: model.RuleSubnet, Value: "203.0.113.0/24"}}
	s := e.api.Settings()
	s.Options = model.Options{KillSwitch: true, AllowLAN: false, Rules: rules}
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	if e.svc.connectCount() != 1 {
		t.Fatal("служба не получила Connect")
	}
	got := e.svc.connects[0]
	if !got.Options.KillSwitch || got.Options.AllowLAN || !slices.Equal(got.Options.Rules, rules) {
		t.Fatalf("настройки в запросе: %+v", got.Options)
	}
	if got.Profile.ID != v.ID || got.Profile.WGConfig != testWGConfig || got.Profile.CallLink != testCallLink {
		t.Fatal("в запросе не тот или неполный профиль")
	}
}

func TestConnectRemembersProfile(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.api.Settings().LastProfileID; got != v.ID {
		t.Fatalf("LastProfileID в памяти %q", got)
	}
	saved, err := profile.LoadSettings(filepath.Join(e.dir, "settings.json"))
	if err != nil || saved.LastProfileID != v.ID {
		t.Fatalf("LastProfileID в файле %q, %v", saved.LastProfileID, err)
	}

	// Окно не может подменить LastProfileID через SaveSettings.
	s := e.api.Settings()
	s.LastProfileID = "чужой"
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if got := e.api.Settings().LastProfileID; got != v.ID {
		t.Fatalf("SaveSettings изменил LastProfileID: %q", got)
	}

	// Отказ службы профиль последним не делает.
	other := e.importProfile(t, map[string]any{"name": "Второй"})
	e.complete(t, other.ID)
	e.svc.connectErr = errors.New("отказ")
	if apiCode(t, e.api.Connect(other.ID)) != codeService {
		t.Fatal("ошибка службы не отдана как service")
	}
	if got := e.api.Settings().LastProfileID; got != v.ID {
		t.Fatalf("неудачное подключение стало последним: %q", got)
	}
}

func TestConnectServiceDown(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	e.svc.connectErr = ipc.ErrClosed
	if apiCode(t, e.api.Connect(v.ID)) != codeServiceDown {
		t.Fatal("обрыв канала не отдан как service_down")
	}
}

func TestStatusServiceDown(t *testing.T) {
	e := newEnv(t)
	e.svc.statusErr = errNoService
	st, err := e.api.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Code != model.ErrServiceDown || st.Phase != model.PhaseError {
		t.Fatalf("состояние при недоступной службе: %+v", st)
	}
	e.svc.statusErr = nil
	e.svc.status = model.Status{Phase: model.PhaseConnected}
	if st, _ := e.api.Status(); st.Phase != model.PhaseConnected {
		t.Fatalf("состояние службы потеряно: %+v", st)
	}
}

func TestPreviewTCPMode(t *testing.T) {
	e := newEnv(t)
	_, err := e.api.PreviewLink(encodeLink(t, map[string]any{"mode": "tcp"}))
	if !errors.Is(err, link.ErrTCPMode) {
		t.Fatalf("ожидалась link.ErrTCPMode, получили %v", err)
	}
	if apiCode(t, err) != codeBadLink {
		t.Fatalf("код %q", apiCode(t, err))
	}
	if _, err := e.api.PreviewLink("freeturn://обрезано"); apiCode(t, err) != codeBadLink {
		t.Fatalf("обрезанная ссылка: %v", err)
	}
}

func TestPreviewErrorHasNoLinkText(t *testing.T) {
	e := newEnv(t)
	raw := encodeLink(t, map[string]any{"v": 7})
	_, err := e.api.PreviewLink(raw)
	if err == nil || strings.Contains(err.Error(), strings.TrimPrefix(raw, "freeturn://")) {
		t.Fatalf("ошибка цитирует ссылку: %v", err)
	}
}

func TestDeleteProfileForgetsLast(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.api.DeleteProfile(v.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.api.Settings().LastProfileID; got != "" {
		t.Fatalf("LastProfileID после удаления %q", got)
	}
	if list, _ := e.api.ListProfiles(); len(list) != 0 {
		t.Fatalf("профиль не удалён: %+v", list)
	}
}

func TestCorruptStoreResetFlow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profiles.dat")
	if err := os.WriteFile(path, []byte("чужие байты"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := profile.Open(path)
	if !errors.Is(err, profile.ErrCorrupt) {
		t.Fatalf("Open: %v", err)
	}
	api := newAPI(apiDeps{Service: &fakeService{}, Store: store, Corrupt: true,
		SettingsPath: filepath.Join(dir, "settings.json")})
	if !api.ProfilesCorrupt() {
		t.Fatal("ProfilesCorrupt = false")
	}
	if list, err := api.ListProfiles(); err != nil || len(list) != 0 {
		t.Fatalf("список повреждённого хранилища: %v, %v", list, err)
	}
	pv, err := api.PreviewLink(encodeLink(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.ConfirmImport(pv.Token); apiCode(t, err) != codeCorrupt {
		t.Fatalf("запись в повреждённое хранилище: %v", err)
	}
	if err := api.ResetProfiles(); err != nil {
		t.Fatal(err)
	}
	if api.ProfilesCorrupt() {
		t.Fatal("ProfilesCorrupt остался после ResetProfiles")
	}
	// Токен пережил отказ и работает после сброса.
	if _, err := api.ConfirmImport(pv.Token); err != nil {
		t.Fatalf("импорт после сброса: %v", err)
	}
	if _, err := os.Stat(path + ".bad"); err != nil {
		t.Fatalf("повреждённый файл не сохранён: %v", err)
	}
}

func TestSaveSettingsAppliesAutostart(t *testing.T) {
	e := newEnv(t)
	s := e.api.Settings()
	s.Autostart = false
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(*e.autostar, []bool{false}) {
		t.Fatalf("вызовы автозапуска: %v", *e.autostar)
	}
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if len(*e.autostar) != 1 {
		t.Fatalf("автозапуск переписан без изменений: %v", *e.autostar)
	}
	loaded, _ := profile.LoadSettings(filepath.Join(e.dir, "settings.json"))
	if loaded.Autostart {
		t.Fatal("настройка не записана в файл")
	}
}

func TestClassifyRule(t *testing.T) {
	e := newEnv(t)
	r, err := e.api.ClassifyRule(" 203.0.113.0/24 ")
	if err != nil || r.Kind != model.RuleSubnet || r.Value != "203.0.113.0/24" {
		t.Fatalf("%+v, %v", r, err)
	}
	if _, err := e.api.ClassifyRule("*.example.test"); apiCode(t, err) != codeBadRule {
		t.Fatalf("шаблон принят: %v", err)
	}
}

func TestSaveDiagnostics(t *testing.T) {
	e := newEnv(t)
	e.svc.logs = []string{"строка 1", "строка 2"}
	path, err := e.api.SaveDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "freeturn-diagnostics-2026-10-31.txt" || filepath.Dir(path) != e.dir {
		t.Fatalf("путь %q", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "строка 1") || !strings.Contains(string(raw), "строка 2") {
		t.Fatalf("содержимое %q, %v", raw, err)
	}
	e.svc.statusErr = ipc.ErrClosed
	if _, err := e.api.SaveDiagnostics(); apiCode(t, err) != codeServiceDown {
		t.Fatalf("без службы: %v", err)
	}
}

func TestHandleLinkEmitsImport(t *testing.T) {
	e := newEnv(t)
	if err := e.api.handleLink(encodeLink(t, nil)); err != nil {
		t.Fatal(err)
	}
	if len(*e.events) != 1 || (*e.events)[0].name != eventImport {
		t.Fatalf("события: %+v", *e.events)
	}
	pv, ok := (*e.events)[0].data[0].(ImportPreview)
	if !ok || pv.Token == "" {
		t.Fatalf("данные события: %+v", (*e.events)[0].data)
	}
	if p := e.api.PendingImport(); p == nil || p.Token != pv.Token {
		t.Fatalf("PendingImport: %+v", p)
	}
	if e.api.PendingImport() != nil {
		t.Fatal("PendingImport отдан дважды")
	}
	if err := e.api.handleLink("freeturn://"); err == nil {
		t.Fatal("пустая ссылка принята")
	}
}

func TestOnServiceUpResumesAwaitingProfile(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	before := e.svc.connectCount()

	e.api.onServiceUp(model.Status{Phase: model.PhaseConnected}, false)
	e.api.bg.Wait()
	if e.svc.connectCount() != before {
		t.Fatal("профиль отправлен службе, которая его не ждёт")
	}
	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle, AwaitingProfile: true}, false)
	e.api.bg.Wait()
	if e.svc.connectCount() != before+1 || e.svc.connects[before].Profile.ID != v.ID {
		t.Fatal("LastProfileID не отправлен заново")
	}
	if n := len(*e.events); n != 2 || (*e.events)[0].name != eventStatus || (*e.events)[1].name != eventStatus {
		t.Fatalf("окну отправлено не по одному состоянию на вызов: %+v", *e.events)
	}
}

func TestOnServiceUpConnectOnLaunch(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	before := e.svc.connectCount()

	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle}, true)
	e.api.bg.Wait()
	if e.svc.connectCount() != before {
		t.Fatal("подключение при запуске выключено, но Connect вызван")
	}
	s := e.api.Settings()
	s.ConnectOnLaunch = true
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	e.api.onServiceUp(model.Status{Phase: model.PhaseConnected}, true)
	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle}, false)
	e.api.bg.Wait()
	if e.svc.connectCount() != before {
		t.Fatal("подключение при запуске сработало не там, где нужно")
	}
	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle}, true)
	e.api.bg.Wait()
	if e.svc.connectCount() != before+1 {
		t.Fatal("подключение при запуске не выполнено")
	}
}

func TestConfirmImportConcurrent(t *testing.T) {
	e := newEnv(t)
	pv, err := e.api.PreviewLink(encodeLink(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, expired := 0, 0
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := e.api.ConfirmImport(pv.Token)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case apiCode(t, err) == codePreviewExpired:
				expired++
			}
		}()
	}
	close(start)
	wg.Wait()
	if ok != 1 || expired != workers-1 {
		t.Fatalf("успехов %d, отказов %d из %d", ok, expired, workers)
	}
	if list, _ := e.api.ListProfiles(); len(list) != 1 {
		t.Fatalf("сохранено профилей: %d", len(list))
	}
}

func TestPreviewsAreCapped(t *testing.T) {
	e := newEnv(t)
	first, err := e.api.PreviewLink(encodeLink(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	var last ImportPreview
	for i := 0; i < maxPreviews; i++ {
		if last, err = e.api.PreviewLink(encodeLink(t, nil)); err != nil {
			t.Fatal(err)
		}
	}
	e.api.mu.Lock()
	n := len(e.api.previews)
	e.api.mu.Unlock()
	if n != maxPreviews {
		t.Fatalf("превью в таблице: %d", n)
	}
	if _, err := e.api.ConfirmImport(first.Token); apiCode(t, err) != codePreviewExpired {
		t.Fatal("самое старое превью не вытеснено")
	}
	if _, err := e.api.ConfirmImport(last.Token); err != nil {
		t.Fatalf("новое превью потеряно: %v", err)
	}
}

func TestPendingImportChecksToken(t *testing.T) {
	e := newEnv(t)
	if err := e.api.handleLink(encodeLink(t, nil)); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(previewTTL)
	if p := e.api.PendingImport(); p != nil {
		t.Fatalf("устаревшее превью отдано: %+v", p)
	}

	if err := e.api.handleLink(encodeLink(t, nil)); err != nil {
		t.Fatal(err)
	}
	pv := (*e.events)[len(*e.events)-1].data[0].(ImportPreview)
	if _, err := e.api.ConfirmImport(pv.Token); err != nil {
		t.Fatal(err)
	}
	if p := e.api.PendingImport(); p != nil {
		t.Fatalf("уже подтверждённое превью отдано: %+v", p)
	}
}

func TestServiceErrorsAreConstant(t *testing.T) {
	// Текст ошибки engine.ErrBusy приходит через канал строкой, коды зависят от его совпадения.
	if busyText != engine.ErrBusy.Error() {
		t.Fatalf("busyText %q разошёлся с engine.ErrBusy %q", busyText, engine.ErrBusy)
	}
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)

	e.svc.connectErr = errors.New(busyText)
	if apiCode(t, e.api.Connect(v.ID)) != codeBusy {
		t.Fatal("ErrBusy службы не отдан как busy")
	}
	secret := `C:\Program Files\FreeTurn\Data\core\secret-path ` + testKey
	e.svc.connectErr = errors.New(secret)
	err := e.api.Connect(v.ID)
	var ae *Error
	if !errors.As(err, &ae) || ae.Code != codeService {
		t.Fatalf("ожидался код service, получили %v", err)
	}
	raw, _ := json.Marshal(ae)
	for _, s := range []string{err.Error(), string(raw), ae.Message} {
		if strings.Contains(s, "secret-path") || strings.Contains(s, testKey) {
			t.Fatalf("текст службы дошёл до окна: %s", s)
		}
	}
	if errors.Unwrap(err) != nil {
		t.Fatal("ошибка хранит текст службы в цепочке")
	}

	// Тот же текст в журнале окна при автоподключении.
	before := len(*e.events)
	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle, AwaitingProfile: true}, false)
	for _, ev := range (*e.events)[before:] {
		for _, d := range ev.data {
			if s, ok := d.(string); ok && strings.Contains(s, "secret-path") {
				t.Fatalf("текст службы в журнале окна: %s", s)
			}
		}
	}
}

func TestSaveSettingsSanitizesRules(t *testing.T) {
	e := newEnv(t)
	s := e.api.Settings()
	s.Options.Rules = []model.Rule{
		{Kind: model.RuleDomain, Value: " Example.TEST. "}, // вид и значение приводятся к норме
		{Kind: model.RuleIP, Value: "203.0.113.0/24"},      // вид берётся по значению
		{Kind: model.RuleDomain, Value: "example.test"},    // повтор
	}
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	want := []model.Rule{{Kind: model.RuleDomain, Value: "example.test"}, {Kind: model.RuleSubnet, Value: "203.0.113.0/24"}}
	if got := e.api.Settings().Options.Rules; !slices.Equal(got, want) {
		t.Fatalf("правила %+v", got)
	}
	saved, _ := profile.LoadSettings(filepath.Join(e.dir, "settings.json"))
	if !slices.Equal(saved.Options.Rules, want) {
		t.Fatalf("правила в файле %+v", saved.Options.Rules)
	}

	bad := e.api.Settings()
	bad.Options.Rules = append(bad.Options.Rules, model.Rule{Kind: model.RuleDomain, Value: "*.example.test"})
	if apiCode(t, e.api.SaveSettings(bad)) != codeBadRule {
		t.Fatal("неверное правило принято")
	}
	if got := e.api.Settings().Options.Rules; !slices.Equal(got, want) {
		t.Fatalf("отказ изменил правила: %+v", got)
	}

	many := e.api.Settings()
	many.Options.Rules = nil
	for i := 0; i <= maxRules; i++ {
		many.Options.Rules = append(many.Options.Rules, model.Rule{Value: fmt.Sprintf("h%d.example.test", i)})
	}
	if apiCode(t, e.api.SaveSettings(many)) != codeTooManyRules {
		t.Fatal("больше 200 правил принято")
	}
	many.Options.Rules = many.Options.Rules[:maxRules]
	if err := e.api.SaveSettings(many); err != nil {
		t.Fatalf("ровно 200 правил: %v", err)
	}
}

func TestSettingsResetFlag(t *testing.T) {
	e := newEnv(t)
	e.api.settingsReset = true
	if !e.api.SettingsReset() {
		t.Fatal("признак не виден")
	}
	if err := e.api.SaveSettings(e.api.Settings()); err != nil {
		t.Fatal(err)
	}
	if e.api.SettingsReset() {
		t.Fatal("признак остался после сохранения")
	}
}

func TestSetWGConfigUsesProfileMTU(t *testing.T) {
	e := newEnv(t)
	zeroMTU := strings.Replace(testWGConfig, "Address", "MTU = 0\nAddress", 1)

	plain := e.importProfile(t, nil)
	if apiCode(t, e.api.SetWGConfig(plain.ID, zeroMTU)) != codeBadConfig {
		t.Fatal("конфиг с MTU 0 принят у профиля без MTU")
	}
	withMTU := e.importProfile(t, map[string]any{"mtu": 1300})
	if err := e.api.SetWGConfig(withMTU.ID, zeroMTU); err != nil {
		t.Fatalf("MTU профиля не учтён: %v", err)
	}
}

func TestUpdateProfileConcurrent(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if err := e.api.SetCallLink(v.ID, testCallLink); err != nil {
				t.Error(err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			if err := e.api.SetWGConfig(v.ID, testWGConfig); err != nil {
				t.Error(err)
			}
		}
	}()
	wg.Wait()
	got, _ := e.store.Get(v.ID)
	if got.CallLink != testCallLink || got.WGConfig != testWGConfig {
		t.Fatal("одно из изменений затёрто другим")
	}
}

func TestPendingUpdate(t *testing.T) {
	e := newEnv(t)
	if u, err := e.api.PendingUpdate(); u != nil || err != nil {
		t.Fatalf("до проверки: %+v, %v", u, err)
	}
	e.api.setUpdate(UpdateInfo{Version: "1.2.0", URL: "https://github.com/o/r/releases/tag/v1.2.0"})
	if len(*e.events) != 1 || (*e.events)[0].name != eventUpdate {
		t.Fatalf("события: %+v", *e.events)
	}
	if got, ok := (*e.events)[0].data[0].(UpdateInfo); !ok || got.Version != "1.2.0" {
		t.Fatalf("данные события: %+v", (*e.events)[0].data)
	}
	// Значение не забывается: окно может перезагрузиться.
	for i := 0; i < 2; i++ {
		u, err := e.api.PendingUpdate()
		if err != nil || u == nil || u.Version != "1.2.0" || u.URL != "https://github.com/o/r/releases/tag/v1.2.0" {
			t.Fatalf("PendingUpdate: %+v, %v", u, err)
		}
	}
	// Новая находка заменяет старую.
	e.api.setUpdate(UpdateInfo{Version: "1.3.0"})
	if u, _ := e.api.PendingUpdate(); u == nil || u.Version != "1.3.0" || u.URL != "" {
		t.Fatalf("после второй находки: %+v", u)
	}
}

func TestUpdateInfoJSONShape(t *testing.T) {
	b, err := json.Marshal(UpdateInfo{Version: "1.0.0", URL: "https://github.com/o/r"})
	if err != nil || string(b) != `{"Version":"1.0.0","URL":"https://github.com/o/r"}` {
		t.Fatalf("%s, %v", b, err)
	}
}

func TestSaveSettingsSplitMode(t *testing.T) {
	e := newEnv(t)
	s := e.api.Settings()
	if s.Options.SplitOff || s.Options.SplitMode != model.SplitBypass {
		t.Fatalf("по умолчанию %+v", s.Options)
	}
	s.Options.SplitOff = true
	s.Options.SplitMode = model.SplitOnly
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	saved, _ := profile.LoadSettings(filepath.Join(e.dir, "settings.json"))
	if !saved.Options.SplitOff || saved.Options.SplitMode != model.SplitOnly {
		t.Fatalf("в файле %+v", saved.Options)
	}

	s.Options.SplitMode = "что-то"
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if got := e.api.Settings().Options.SplitMode; got != model.SplitBypass {
		t.Fatalf("незнакомый режим сохранён как %q", got)
	}
}

func TestSanitizeRulesKeepsCommentAndOff(t *testing.T) {
	got, err := sanitizeRules([]model.Rule{
		{Value: "Example.com", Comment: "  работа\n", Off: true},
		{Value: "example.com", Comment: "другой"},
		{Value: "1.2.3.4"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Rule{
		{Kind: model.RuleDomain, Value: "example.com", Comment: "работа", Off: true},
		{Kind: model.RuleIP, Value: "1.2.3.4"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("sanitizeRules = %+v, want %+v", got, want)
	}
}

func TestSaveSettingsOldRulesJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	raw := `{"Options":{"KillSwitch":true,"Rules":[{"Kind":"domain","Value":"example.com"}]}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := profile.LoadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Rule{{Kind: model.RuleDomain, Value: "example.com"}}
	if !slices.Equal(s.Options.Rules, want) || s.Options.Rules[0].Comment != "" || s.Options.Rules[0].Off {
		t.Fatalf("Rules = %+v", s.Options.Rules)
	}
}

// checkEnv: профиль подключён с правилами connectedRules, потом сохранены правила now.
func checkEnv(t *testing.T, connectedRules, now []model.Rule) *testEnv {
	t.Helper()
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	save := func(rules []model.Rule) {
		s := e.api.Settings()
		s.Options.Rules = rules
		if err := e.api.SaveSettings(s); err != nil {
			t.Fatal(err)
		}
	}
	save(connectedRules)
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	save(now)
	return e
}

func hop(addr string, via model.Via) model.ProbeHop {
	return model.ProbeHop{Addr: netip.MustParseAddr(addr), Via: via}
}

func TestCheckAddressOffline(t *testing.T) {
	e := checkEnv(t, nil, rulesFor("1.2.3.4"))
	e.svc.probeErr = ipc.ErrNotConnected
	r, err := e.api.CheckAddress("1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	if r.Rules.Verdict != split.VerdictDirect || r.Live || len(r.Hops) != 0 {
		t.Fatalf("CheckAddress = %+v", r)
	}
}

func TestCheckAddressServiceDown(t *testing.T) {
	e := checkEnv(t, nil, nil)
	e.svc.probeErr = ipc.ErrClosed
	r, err := e.api.CheckAddress("1.2.3.4")
	if err != nil || r.Live {
		t.Fatalf("CheckAddress = %+v, %v", r, err)
	}
}

func TestCheckAddressBadInput(t *testing.T) {
	e := checkEnv(t, nil, nil)
	_, err := e.api.CheckAddress("10.0.0.0/8")
	if apiCode(t, err) != codeBadRule || len(e.svc.probed) != 0 {
		t.Fatalf("err = %v, probed %v", err, e.svc.probed)
	}
}

func TestCheckAddressReasons(t *testing.T) {
	cases := []struct {
		name           string
		connected, now []model.Rule
		input          string
		hop            model.ProbeHop
		expect         split.Verdict
		reason         string
	}{
		{"совпадает", rulesFor("example.com"), rulesFor("example.com"), "example.com", hop("93.184.216.34", model.ViaDirect), split.VerdictDirect, ""},
		{"правила изменены", nil, rulesFor("1.2.3.4"), "1.2.3.4", hop("1.2.3.4", model.ViaTunnel), split.VerdictDirect, "rules_changed"},
		{"новый адрес домена", rulesFor("example.com"), rulesFor("example.com"), "example.com", hop("5.5.5.5", model.ViaTunnel), split.VerdictDirect, "new_address"},
		{"другой адаптер", nil, nil, "1.1.1.1", hop("1.1.1.1", model.ViaOther), split.VerdictTunnel, "other_route"},
		{"маршрут не узнать", nil, nil, "1.1.1.1", hop("1.1.1.1", ""), split.VerdictTunnel, "route_error"},
		{"локальная сеть", nil, nil, "192.168.1.1", model.ProbeHop{Addr: netip.MustParseAddr("192.168.1.1"), Via: model.ViaDirect, Local: true, Outside: true}, split.VerdictTunnel, "local_network"},
		{"вне AllowedIPs", nil, nil, "8.8.8.8", model.ProbeHop{Addr: netip.MustParseAddr("8.8.8.8"), Via: model.ViaDirect, Outside: true}, split.VerdictTunnel, "outside_allowed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := checkEnv(t, c.connected, c.now)
			e.svc.hops = []model.ProbeHop{c.hop}
			r, err := e.api.CheckAddress(c.input)
			if err != nil {
				t.Fatal(err)
			}
			if !r.Live || len(r.Hops) != 1 {
				t.Fatalf("CheckAddress = %+v", r)
			}
			h := r.Hops[0]
			if h.Addr != c.hop.Addr.String() || h.Expect != c.expect || h.Via != c.hop.Via || h.Reason != c.reason {
				t.Fatalf("hop = %+v", h)
			}
		})
	}
}

func TestCheckAddressUnresolved(t *testing.T) {
	e := checkEnv(t, rulesFor("example.com"), rulesFor("example.com"))
	r, err := e.api.CheckAddress("example.com")
	if err != nil || !r.Live || !r.Unresolved || len(r.Hops) != 0 {
		t.Fatalf("CheckAddress = %+v, %v", r, err)
	}
}

func rulesFor(values ...string) []model.Rule {
	out := make([]model.Rule, 0, len(values))
	for _, v := range values {
		out = append(out, model.Rule{Value: v})
	}
	return out
}

func TestCheckAddressRulesUseResolvedAddrs(t *testing.T) {
	e := checkEnv(t, rulesFor("93.184.0.0/16"), rulesFor("93.184.0.0/16"))
	e.svc.hops = []model.ProbeHop{hop("93.184.216.34", model.ViaDirect)}
	r, err := e.api.CheckAddress("example.org")
	if err != nil {
		t.Fatal(err)
	}
	if r.Rules.Verdict != split.VerdictDirect || r.Rules.Match.Rule.Value != "93.184.0.0/16" {
		t.Fatalf("Rules = %+v", r.Rules)
	}
}

func TestSaveSettingsCleansApps(t *testing.T) {
	e := newEnv(t)
	s := e.api.Settings()
	s.Options.Apps = []model.AppRule{
		{Path: `C:\Apps\App.exe`, Comment: " дом "},
		{Path: "c:/apps/APP.EXE"},
	}
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	want := []model.AppRule{{Path: `C:\Apps\App.exe`, Comment: "дом"}}
	if got := e.api.Settings().Options.Apps; !slices.Equal(got, want) {
		t.Fatalf("Apps = %+v", got)
	}
	saved, err := profile.LoadSettings(filepath.Join(e.dir, "settings.json"))
	if err != nil || !slices.Equal(saved.Options.Apps, want) {
		t.Fatalf("в файле Apps = %+v, %v", saved.Options.Apps, err)
	}
}

func TestSaveSettingsRejectsBadApp(t *testing.T) {
	e := newEnv(t)
	s := e.api.Settings()
	s.Options.Apps = []model.AppRule{{Path: "app.exe"}}
	if code := apiCode(t, e.api.SaveSettings(s)); code != codeBadApp {
		t.Fatalf("код %q", code)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("настройки записаны: %v", err)
	}
}

func TestSaveSettingsTooManyApps(t *testing.T) {
	e := newEnv(t)
	s := e.api.Settings()
	for i := range split.MaxApps + 1 {
		s.Options.Apps = append(s.Options.Apps, model.AppRule{Path: fmt.Sprintf(`C:\Apps\app%d.exe`, i)})
	}
	if code := apiCode(t, e.api.SaveSettings(s)); code != codeTooManyApps {
		t.Fatalf("код %q", code)
	}
}

func TestSettingsCopiesApps(t *testing.T) {
	e := newEnv(t)
	s := e.api.Settings()
	s.Options.Apps = []model.AppRule{{Path: `C:\Apps\a.exe`}}
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	got := e.api.Settings()
	got.Options.Apps[0].Path = `C:\Apps\changed.exe`
	if p := e.api.Settings().Options.Apps[0].Path; p != `C:\Apps\a.exe` {
		t.Fatalf("настройки API изменились через копию: %s", p)
	}
}

func TestOldSettingsWithoutApps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	raw := `{"Options":{"KillSwitch":true}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := profile.LoadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Options.AppsActive() || len(s.Options.Apps) != 0 {
		t.Fatalf("Apps = %+v", s.Options.Apps)
	}
}

func TestConnectSendsApps(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	s := e.api.Settings()
	apps := []model.AppRule{{Path: `C:\Apps\a.exe`, Comment: "игра"}}
	s.Options.Apps = apps
	if err := e.api.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.svc.connects[0].Options.Apps; !slices.Equal(got, apps) {
		t.Fatalf("в запросе Apps = %+v", got)
	}
}

func TestPickApp(t *testing.T) {
	e := newEnv(t)
	if got, err := e.api.PickApp(); got != "" || err != nil {
		t.Fatalf("отмена: %q, %v", got, err)
	}
	want := [3]string{"Выберите программу", "Программы", "*.exe"}
	if len(e.picked) != 1 || e.picked[0] != want {
		t.Fatalf("аргументы диалога %v", e.picked)
	}

	e.pickPath = "c:/apps/./App.exe"
	if got, err := e.api.PickApp(); got != `c:\apps\App.exe` || err != nil {
		t.Fatalf("выбор: %q, %v", got, err)
	}

	e.pickPath = `C:\Apps\readme.txt`
	_, err := e.api.PickApp()
	if code := apiCode(t, err); code != codeBadApp {
		t.Fatalf("не exe: код %q", code)
	}

	// Wails v3 на Windows сообщает об отмене ошибкой, а не пустой строкой.
	e.pickPath, e.pickErr = "", errors.New("cancelled by user")
	if got, err := e.api.PickApp(); got != "" || err != nil {
		t.Fatalf("отмена ошибкой Wails: %q, %v", got, err)
	}

	e.pickPath, e.pickErr = "", errors.New("диалог упал")
	_, err = e.api.PickApp()
	if code := apiCode(t, err); code != codeSettings {
		t.Fatalf("сбой диалога: код %q", code)
	}
}

func TestQueriesPassesSince(t *testing.T) {
	e := newEnv(t)
	e.svc.page = model.QueryPage{Entries: []model.QueryEntry{{Seq: 6, Name: "www.example.com"}}, Last: 6, Active: true}
	got, err := e.api.Queries(5)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Entries) != 1 || got.Last != 6 || !got.Active || !slices.Equal(e.svc.since, []uint64{5}) {
		t.Fatalf("Queries = %+v, служба получила %v", got, e.svc.since)
	}
}

func TestQueriesServiceDown(t *testing.T) {
	e := newEnv(t)
	e.svc.queriesErr = errNoService
	_, err := e.api.Queries(0)
	if code := apiCode(t, err); code != codeServiceDown {
		t.Fatalf("код %q", code)
	}
	if code := apiCode(t, e.api.ClearQueries()); code != codeServiceDown {
		t.Fatalf("ClearQueries: код %q", code)
	}
}

func TestClearQueries(t *testing.T) {
	e := newEnv(t)
	if err := e.api.ClearQueries(); err != nil {
		t.Fatal(err)
	}
	if e.svc.cleared != 1 {
		t.Fatalf("очищено %d раз", e.svc.cleared)
	}
}

// Журнал запросов не попадает в файл диагностики: в нём имена сайтов.
func TestDiagnosticsWithoutQueries(t *testing.T) {
	e := newEnv(t)
	e.svc.logs = []string{"служба работает"}
	e.svc.page = model.QueryPage{Entries: []model.QueryEntry{{Seq: 1, Name: "secret-name.example"}}, Last: 1}
	path, err := e.api.SaveDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "secret-name") {
		t.Fatalf("в диагностике имя из журнала запросов: %q", data)
	}
	if len(e.svc.since) != 0 {
		t.Fatal("диагностика спросила журнал запросов")
	}
}

// Куки в тестах только выдуманные.
const testCookies = "remixsid=FAKE-COOKIE-VALUE; remixnsid=FAKE-NSID"

// vkEnv - окружение с полным профилем vk и службой без сессии VK.
func vkEnv(t *testing.T) (*testEnv, ProfileView) {
	t.Helper()
	e := newEnv(t)
	v := e.importProfile(t, nil)
	e.complete(t, v.ID)
	e.svc.status = model.Status{Phase: model.PhaseIdle}
	e.svc.calls = nil
	e.loginResult = vklogin.Result{Cookies: testCookies, UserAgent: "FakeAgent/1.0"}
	return e, v
}

func (e *testEnv) calls() []string {
	e.svc.mu.Lock()
	defer e.svc.mu.Unlock()
	return slices.Clone(e.svc.calls)
}

func TestConnectLogsInFirst(t *testing.T) {
	e, v := vkEnv(t)
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.calls(); !slices.Equal(got, []string{"run", "set", "connect"}) {
		t.Fatalf("порядок вызовов %v", got)
	}
	want := model.VKSession{Cookies: testCookies, UserAgent: "FakeAgent/1.0"}
	if len(e.svc.vkSessions) != 1 || e.svc.vkSessions[0] != want {
		t.Fatalf("служба получила сессию %+v", e.svc.vkSessions)
	}
}

func TestConnectNoLoginNoConnect(t *testing.T) {
	e, v := vkEnv(t)
	e.loginErr = vklogin.ErrCancelled
	err := e.api.Connect(v.ID)
	if apiCode(t, err) != codeVKLoginCancelled || err.Error() != "Без входа в VK подключиться нельзя" {
		t.Fatalf("ошибка %v", err)
	}
	if e.svc.connectCount() != 0 || len(e.svc.vkSessions) != 0 {
		t.Fatalf("без входа служба получила вызовы %v", e.calls())
	}
}

func TestConnectWebView2Missing(t *testing.T) {
	e, v := vkEnv(t)
	e.loginErr = vklogin.ErrWebView2Missing
	err := e.api.Connect(v.ID)
	if apiCode(t, err) != codeWebView2Missing || err.Error() != "Для входа в VK нужен WebView2 Runtime" {
		t.Fatalf("ошибка %v", err)
	}
	if e.svc.connectCount() != 0 {
		t.Fatal("Connect отправлен без входа")
	}
}

// Сбой окна (не запустилось, мусор в выводе): постоянный текст, подробности вывода в журнал
// окна не попадают.
func TestConnectLoginFailed(t *testing.T) {
	e, v := vkEnv(t)
	e.loginErr = errors.New("окно входа в VK: подробность-вывода")
	err := e.api.Connect(v.ID)
	if apiCode(t, err) != codeVKLoginFailed || err.Error() != "Окно входа в VK не открылось, подробности в журнале" {
		t.Fatalf("ошибка %v", err)
	}
	if e.svc.connectCount() != 0 {
		t.Fatal("Connect отправлен без входа")
	}
	var logs []string
	for _, ev := range *e.events {
		if ev.name == eventLog {
			logs = append(logs, fmt.Sprint(ev.data...))
		}
	}
	if !slices.Equal(logs, []string{"окно входа в VK не открылось"}) {
		t.Fatalf("журнал окна %q", logs)
	}
}

func TestConnectDirectSkipsLogin(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, map[string]any{"provider": "direct"})
	e.complete(t, v.ID)
	e.svc.status = model.Status{Phase: model.PhaseIdle}
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	if e.logins != 0 || len(e.svc.vkSessions) != 0 || e.svc.connectCount() != 1 {
		t.Fatalf("профиль direct: окон %d, вызовы %v", e.logins, e.calls())
	}
}

func TestConnectWithSessionSkipsLogin(t *testing.T) {
	e, v := vkEnv(t)
	e.svc.status.VKSession = true
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	if got := e.calls(); !slices.Equal(got, []string{"connect"}) {
		t.Fatalf("при сохранённой сессии вызовы %v", got)
	}
}

func TestConnectEmitsVKLoginEvent(t *testing.T) {
	e, v := vkEnv(t)
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	var got []any
	for _, ev := range *e.events {
		if ev.name == eventVKLogin {
			got = append(got, ev.data...)
		}
	}
	if !slices.Equal(got, []any{true, false}) {
		t.Fatalf("события vkLogin %v", got)
	}
}

// Служба недоступна: окно входа не открывается, ответ как у остальных вызовов службы.
func TestConnectLoginServiceDown(t *testing.T) {
	e, v := vkEnv(t)
	e.svc.statusErr = errNoService
	if apiCode(t, e.api.Connect(v.ID)) != codeServiceDown || e.logins != 0 {
		t.Fatalf("без службы окон входа %d", e.logins)
	}
}

func TestVKLoginSetsSession(t *testing.T) {
	e, _ := vkEnv(t)
	if err := e.api.VKLogin(); err != nil {
		t.Fatal(err)
	}
	if got := e.calls(); !slices.Equal(got, []string{"run", "set"}) {
		t.Fatalf("вызовы %v", got)
	}
	e.loginErr = vklogin.ErrCancelled
	if apiCode(t, e.api.VKLogin()) != codeVKLoginCancelled {
		t.Fatal("отмена входа не отдана как vk_login_cancelled")
	}
}

func TestVKLogoutBusy(t *testing.T) {
	for _, ph := range []model.Phase{model.PhaseConnecting, model.PhaseVKLogin, model.PhaseConnected, model.PhaseReconnecting, model.PhaseBlocked} {
		e, _ := vkEnv(t)
		e.svc.status = model.Status{Phase: ph, VKSession: true}
		err := e.api.VKLogout()
		if apiCode(t, err) != codeVKBusy || err.Error() != "Сначала отключитесь" {
			t.Fatalf("%s: ошибка %v", ph, err)
		}
		if e.svc.vkClears != 0 {
			t.Fatalf("%s: сессия забыта посреди подключения", ph)
		}
	}
}

func TestVKLogoutIdle(t *testing.T) {
	for _, ph := range []model.Phase{model.PhaseIdle, model.PhaseError} {
		e, _ := vkEnv(t)
		e.svc.status = model.Status{Phase: ph, VKSession: true}
		if err := e.api.VKLogout(); err != nil {
			t.Fatalf("%s: %v", ph, err)
		}
		if e.svc.vkClears != 1 {
			t.Fatalf("%s: ClearVKSession вызван %d раз", ph, e.svc.vkClears)
		}
	}
}

// Служба отвергла куки с их текстом в ошибке: ни ответ API, ни события окна куки не несут.
func TestVKLoginErrorHidesCookies(t *testing.T) {
	e, v := vkEnv(t)
	e.svc.setVKErr = fmt.Errorf("куки VK не подходят: %s", testCookies)
	for name, call := range map[string]func() error{
		"Connect": func() error { return e.api.Connect(v.ID) },
		"VKLogin": e.api.VKLogin,
	} {
		err := call()
		if err == nil {
			t.Fatalf("%s: ошибка службы потеряна", name)
		}
		for cur := err; cur != nil; cur = errors.Unwrap(cur) {
			if strings.Contains(cur.Error(), "FAKE-COOKIE") {
				t.Fatalf("%s: куки в тексте ошибки: %v", name, cur)
			}
		}
		if b := marshalError(err); strings.Contains(string(b), "FAKE-COOKIE") {
			t.Fatalf("%s: куки в ответе окну: %s", name, b)
		}
	}
	if e.svc.connectCount() != 0 {
		t.Fatal("Connect отправлен без принятой сессии")
	}
	for _, ev := range *e.events {
		if strings.Contains(fmt.Sprint(ev.data...), "FAKE-COOKIE") {
			t.Fatalf("куки в событии %s", ev.name)
		}
	}
}

// lastVK - окружение vk, где профиль уже подключали (LastProfileID задан), а сессии VK у
// службы теперь нет.
func lastVK(t *testing.T, onLaunch bool) *testEnv {
	t.Helper()
	e, v := vkEnv(t)
	e.svc.status.VKSession = true
	if err := e.api.Connect(v.ID); err != nil {
		t.Fatal(err)
	}
	if onLaunch {
		s := e.api.Settings()
		s.ConnectOnLaunch = true
		if err := e.api.SaveSettings(s); err != nil {
			t.Fatal(err)
		}
	}
	e.svc.mu.Lock()
	e.svc.status.VKSession = false
	e.svc.calls = nil
	e.svc.mu.Unlock()
	return e
}

// После перезапуска службы профиль уходит без входа: сеть может быть заблокирована, а
// отсутствие сессии покрывают фаза vk_login и запасной путь.
func TestOnServiceUpRestoreSkipsLogin(t *testing.T) {
	e := lastVK(t, false)
	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle, AwaitingProfile: true}, false)
	e.api.bg.Wait()
	if got := e.calls(); !slices.Equal(got, []string{"connect"}) {
		t.Fatalf("восстановление профиля: вызовы %v", got)
	}
}

func TestOnServiceUpLaunchLogsIn(t *testing.T) {
	e := lastVK(t, true)
	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle}, true)
	e.api.bg.Wait()
	if got := e.calls(); !slices.Equal(got, []string{"run", "set", "connect"}) {
		t.Fatalf("подключение при запуске: вызовы %v", got)
	}
}

// gateLogin держит окно входа открытым до release или отмены ctx; started - окно открыто.
func gateLogin(e *testEnv) (started chan struct{}, release chan struct{}) {
	started, release = make(chan struct{}, 8), make(chan struct{})
	e.loginWait = func(ctx context.Context) error {
		started <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return started, release
}

func waitChan(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

// Пока окно входа ждёт человека, supervisor продолжает следить за каналом: обрыв службы
// замечается сразу. Второе автоматическое подключение не начинается.
func TestOnServiceUpDoesNotBlockSupervisor(t *testing.T) {
	fastRetry(t)
	e := lastVK(t, true)
	started, release := gateLogin(e)

	sc := &script{}
	c := newFakeConn(model.Status{Phase: model.PhaseIdle})
	sc.add(c)
	r := newRecorder()
	returned := make(chan struct{}, 1)
	s := newSupervisor(sc.dial, r.onEvent, r.onDown, func(st model.Status, first bool) {
		r.onUp(st, first)
		e.api.onServiceUp(st, first)
		returned <- struct{}{}
	})
	s.Start()
	defer s.Stop()

	waitChan(t, started, "окно входа не открыто")
	waitChan(t, returned, "onUp ждёт окно входа")
	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle}, true)

	c.Close()
	if got := r.waitLog(t, 2); got[1] != "down" {
		t.Fatalf("обрыв службы не замечен, пока открыто окно входа: %v", got)
	}

	close(release)
	e.api.bg.Wait()
	if e.logins != 1 || e.svc.connectCount() != 2 { // 2: первое подключение из lastVK
		t.Fatalf("окон входа %d, подключений %d", e.logins, e.svc.connectCount())
	}
}

// Выход из программы закрывает окно входа, и фоновое подключение заканчивается без Connect.
func TestOnServiceUpShutdownUnblocks(t *testing.T) {
	e := lastVK(t, true)
	started, _ := gateLogin(e)
	e.api.onServiceUp(model.Status{Phase: model.PhaseIdle}, true)
	waitChan(t, started, "окно входа не открыто")
	e.api.login.Close()
	done := make(chan struct{})
	go func() { e.api.bg.Wait(); close(done) }()
	waitChan(t, done, "фоновое подключение не закончилось после Close")
	if got := e.calls(); !slices.Equal(got, []string{"run"}) {
		t.Fatalf("после выхода вызовы %v", got)
	}
	if _, err := e.api.login.Do(context.Background()); !errors.Is(err, context.Canceled) {
		t.Fatalf("после Close окно входа открывается снова: %v", err)
	}
}
