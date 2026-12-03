// Package engine выстраивает подключение по шагам, откатывает его при сбое и держит
// состояние, которое видит окно. Весь системный ввод-вывод идёт через интерфейсы из deps.go.
//
// Каждое подключение ведёт один рабочий поток, он живёт от Connect до конца отката. Потоку
// можно только отменить контекст, причина отмены говорит, чем закончить: откат всегда идёт
// в потоке, в одном месте.
//
// Блокировки:
//   - ctl упорядочивает команды Connect, Disconnect, ArmBlock, AwaitProfile;
//   - mu защищает статус и поля сессии, при вызовах зависимостей не держится;
//   - notifyMu держит порядок OnChange, берётся раньше mu;
//   - vkMu упорядочивает обновления признака сессии VK, берётся раньше notifyMu;
//   - fwMu держится на время одного вызова брандмауэра. Вызовы не пересекаются, исключение
//     одно: зависшую установку Disconnect обходит через Disable, см. awaitRollback;
//   - session.netMu разводит монитор и откат, берётся раньше fwMu и mu. Команд монитор не
//     ждёт, поэтому ctl не берёт, а под netMu не вызывает OnChange.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/vanbujhm/freeturn-windows/internal/firewall"
	"github.com/vanbujhm/freeturn-windows/internal/model"
	"github.com/vanbujhm/freeturn-windows/internal/netcfg"
	"github.com/vanbujhm/freeturn-windows/internal/secretmask"
	"github.com/vanbujhm/freeturn-windows/internal/split"
	"github.com/vanbujhm/freeturn-windows/internal/wgconf"
)

// Уровни журнала совпадают с уровнями ядра.
const (
	levelInfo  = "info"
	levelWarn  = "warn"
	levelError = "error"
)

// Состояния ядра, которые приходят в OnCoreState.
const (
	coreIdle         = "idle"
	coreConnecting   = "connecting"
	coreConnected    = "connected"
	coreAuthRequired = "auth_required"
	coreError        = "error"
)

// minConfigToken - длина, с которой слово неразобранного конфига считается секретом.
const minConfigToken = 16

// ErrBusy: подключение или отключение уже идёт.
var ErrBusy = errors.New("engine: подключение уже идёт")

// ErrVKCookies: ядро не приняло куки VK. Текст ошибки ядра наружу не идёт: он может
// цитировать куки.
var ErrVKCookies = errors.New("куки VK не подходят")

// errDisconnected - причина отмены по команде Disconnect.
var errDisconnected = errors.New("engine: отключено по команде")

// failure - причина отмены или сбоя шага. msg ещё не прошёл через Masker.
type failure struct {
	code model.ErrorCode
	msg  string
}

func (f *failure) Error() string { return string(f.code) + ": " + f.msg }

func failed(code model.ErrorCode, err error) error {
	return &failure{code: code, msg: err.Error()}
}

// session - одно подключение. Поля из первого блока не меняются после создания, второй блок
// принадлежит рабочему потоку, третий защищён Engine.mu. До established третий блок пишет
// только рабочий поток, поэтому свои записи он читает без mu. Менять эти поля из другого
// потока можно только после established.
type session struct {
	req     model.ConnectRequest
	ctx     context.Context
	cancel  context.CancelCauseFunc
	done    chan struct{} // закрыт после отката
	coreUp  chan struct{} // закрыт при первом connected от ядра
	vkLogin chan struct{} // ёмкость 1: вход в VK начался или кончился, таймер шага 3 смотрит статус

	// netMu держит монитор, пока он трогает сеть или ядро, и откат целиком. Иначе опоздавший
	// SetBypass оставил бы маршруты после ClearBypass.
	netMu sync.Mutex

	undo      []func()
	holdBlock bool // сбой не снимает блокировку
	keepBlock bool // решение для текущего отката
	// kill: сессия брандмауэра держит kill switch. Он стоит, пока держится блокировка от
	// прошлого подключения или от ArmBlock, и с шага 5, если его включил человек.
	kill bool
	apps []string // программы только через туннель, без выключенных
	// proxy - DNS-прокси сеанса, nil: не запущен. tun4 и tun6 - индексы адаптера туннеля.
	proxy      RunningProxy
	tun4, tun6 uint32

	listening   bool // события ядра принимаются
	coreSeen    bool
	coreState   string // последнее состояние от ядра
	established bool   // шаг 5 пройден
	netLost     bool   // физической сети нет, маршруты ждут её возвращения
	bypassDirty bool   // исключения не дошли до системы, следующая сверка повторит
	ph          model.Physical
	listen      netip.AddrPort
	cfg         *wgconf.Config
	rules       split.Compiled
	dev         TunnelDevice
	luid        uint64
	resolved    []netip.Addr
	domainsAt   time.Time // когда домены разрешались в последний раз
	nudgedAt    time.Time // когда монитор в последний раз будил ядро
	txBytes     int64     // сколько устройство отправило к прошлому такту
	txSeen      bool      // txBytes задан, есть с чем сравнивать
}

// push кладёт обратную операцию на стек отката.
func (s *session) push(fn func()) { s.undo = append(s.undo, fn) }

// stopped возвращает причину отмены, если сессию уже отменили.
func (s *session) stopped() error {
	if s.ctx.Err() != nil {
		return context.Cause(s.ctx)
	}
	return nil
}

// addResolved добавляет адреса доменов без повторов и сообщает, появились ли новые.
func (s *session) addResolved(addrs []netip.Addr) bool {
	added := false
	for _, a := range addrs {
		a = a.Unmap()
		if a.IsValid() && !slices.Contains(s.resolved, a) {
			s.resolved = append(s.resolved, a)
			added = true
		}
	}
	return added
}

// listed возвращает префиксы правил и адреса доменов как /32 и /128, без повторов.
func (s *session) listed() []netip.Prefix {
	out := slices.Clone(s.rules.Prefixes)
	for _, a := range s.resolved {
		if p := netip.PrefixFrom(a, a.BitLen()); !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// bypass возвращает то, что идёт мимо туннеля: список правил, если через туннель идёт не
// только он.
func (s *session) bypass() []netip.Prefix {
	if s.req.Options.TunnelOnly() {
		return nil
	}
	return s.listed()
}

// firewallOptions собирает сессию брандмауэра для текущих адресов. DNS конфига действует
// только вместе с kill switch, и тогда уже на шаге 1: блокировка от прошлого подключения
// закрывала DNS мимо конфига, и блок программ не должен этот запрет снять.
func (s *session) firewallOptions() firewall.Options {
	dns := s.cfg.DNS
	if s.proxy != nil {
		// Разрешение loopback (13) ниже запрета DNS (14): прокси нужно своё исключение.
		dns = append(slices.Clone(dns), proxyDNS)
	}
	return firewall.Options{
		TunLUID:    s.luid,
		DNS:        dns,
		AllowLAN:   s.req.Options.AllowLAN,
		Bypass:     s.bypass(),
		KillSwitch: s.kill,
		Apps:       s.apps,
	}
}

// restingPhase - фаза, в которую сессия возвращается после входа в VK.
func (s *session) restingPhase(streams int) model.Phase {
	switch {
	case !s.established:
		return model.PhaseConnecting
	case streams > 0 && !s.netLost:
		return model.PhaseConnected
	default:
		return model.PhaseReconnecting
	}
}

// signalVKLogin будит ожидание шага 3. Сигнал не копится: таймер смотрит статус.
func (s *session) signalVKLogin() {
	select {
	case s.vkLogin <- struct{}{}:
	default:
	}
}

// Engine - движок подключения. Туннель один на машину, поэтому и Engine один.
type Engine struct {
	d Deps

	ctl      sync.Mutex
	notifyMu sync.Mutex

	mu   sync.Mutex
	st   model.Status
	sess *session
	mask *secretmask.Masker
	// vkSession - есть ли у ядра сохранённая сессия VK. Живёт вне st: Connect и откат
	// заменяют статус целиком, snapshot кладёт признак в каждый снимок.
	vkSession bool
	// vkMu упорядочивает обновления vkSession: опрос ядра и запись идут под ним, поэтому
	// поздний ответ ядра не затирает более новый. Берётся раньше notifyMu.
	vkMu sync.Mutex

	fwMu   sync.Mutex
	fwOn   bool        // блокировка стоит
	fwBusy atomic.Bool // идёт Enable или Update, читается без fwMu
}

// New создаёт движок в состоянии Idle.
func New(d Deps) *Engine {
	if d.OnChange == nil {
		d.OnChange = func(model.Status) {}
	}
	if d.Logf == nil {
		d.Logf = func(string, string) {}
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.CoreTimeout == 0 {
		d.CoreTimeout = defaultCoreTimeout
	}
	if d.HandshakeTimeout == 0 {
		d.HandshakeTimeout = defaultHandshakeTimeout
	}
	if d.FirewallGrace == 0 {
		d.FirewallGrace = defaultFirewallGrace
	}
	e := &Engine{d: d, st: model.Status{Phase: model.PhaseIdle}}
	e.refreshVKSession()
	return e
}

// Connect запускает подключение и сразу возвращается. Результат виден в статусе, ошибка
// только ErrBusy. Из Blocked подключиться можно: блокировка держится, пока туннель не готов.
func (e *Engine) Connect(req model.ConnectRequest) error {
	// Идущее отключение это тоже занято, а не повод ждать.
	if !e.ctl.TryLock() {
		return ErrBusy
	}
	defer e.ctl.Unlock()

	ctx, cancel := context.WithCancelCause(context.Background())
	s := &session{
		req:     req,
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
		coreUp:  make(chan struct{}),
		vkLogin: make(chan struct{}, 1),
	}
	busy := false
	e.update(func(st *model.Status) bool {
		if e.sess != nil {
			busy = true
			return false
		}
		e.sess = s
		e.mask = secretmask.ForProfile(req.Profile, nil)
		s.holdBlock = st.Phase == model.PhaseBlocked
		*st = model.Status{Phase: model.PhaseConnecting, ProfileID: req.Profile.ID}
		return true
	})
	if busy {
		cancel(nil)
		return ErrBusy
	}
	go e.run(s)
	return nil
}

// Disconnect отменяет подключение, ждёт конца отката и снимает блокировку, если она осталась.
func (e *Engine) Disconnect() {
	e.ctl.Lock()
	defer e.ctl.Unlock()

	e.mu.Lock()
	s := e.sess
	e.mu.Unlock()
	if s != nil {
		s.cancel(errDisconnected)
		e.awaitRollback(s)
	}
	e.fwClear()
	e.update(func(st *model.Status) bool {
		*st = model.Status{Phase: model.PhaseIdle, Warnings: st.Warnings}
		return true
	})
	e.logf(levelInfo, "отключено")
}

// awaitRollback ждёт конца отката. Срок транзакции WFP ограничивает только её начало, поэтому
// установка может висеть сколько угодно, а человек не должен оставаться без интернета. Если
// за FirewallGrace откат не кончился и установка ещё идёт, Disable вызывается мимо fwMu:
// firewall.Disable установку не ждёт, а опоздавшая установка закрывает свою сессию сама.
// Поток всё равно дожидаемся: откат выполняется только в нём.
func (e *Engine) awaitRollback(s *session) {
	timer := time.NewTimer(e.d.FirewallGrace)
	defer timer.Stop()
	select {
	case <-s.done:
		return
	case <-timer.C:
	}
	if e.fwBusy.Load() {
		e.logf(levelWarn, "брандмауэр не отвечает, блокировка снята без ожидания")
		e.d.FW.Disable()
	}
	<-s.done
}

// Status возвращает снимок состояния.
func (e *Engine) Status() model.Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.snapshot()
}

// OnCoreState принимает состояние ядра. Вызывается из потока ядра и не блокируется на шагах.
func (e *Engine) OnCoreState(state string, streams, total int, errMsg string) {
	var fatal *failure
	switch state {
	case coreError:
		fatal = &failure{code: e.d.Classify(errMsg), msg: errMsg}
	case coreIdle:
		// Приём закрывается раньше core.Stop, значит это не наша остановка: ядро умерло.
		// idle шлёт только конец session.Run, начало Run всегда публикует connecting.
		fatal = &failure{code: model.ErrCore, msg: "ядро остановилось без команды"}
	}
	// Ядро просит вход, когда сессии нет или она истекла, а ошибка входа могла её стереть.
	if state == coreAuthRequired || state == coreError {
		e.refreshVKSession()
	}
	e.update(func(st *model.Status) bool {
		s := e.sess
		if s == nil || !s.listening {
			return false
		}
		changed := st.Streams != streams || st.Total != total
		st.Streams, st.Total = streams, total
		s.coreState = state
		if fatal != nil {
			s.cancel(fatal)
			return changed
		}
		switch state {
		case coreAuthRequired:
			if st.Phase != model.PhaseVKLogin {
				st.Phase = model.PhaseVKLogin
				s.signalVKLogin()
				changed = true
			}
			return changed
		case coreConnected:
			if !s.coreSeen {
				s.coreSeen = true
				close(s.coreUp)
			}
		}
		switch {
		case st.Phase == model.PhaseVKLogin && (state == coreConnecting || state == coreConnected):
			// Ядро пошло дальше: вход кончился.
			st.Phase = s.restingPhase(streams)
			s.signalVKLogin()
			changed = true
		case state == coreConnected && st.Phase == model.PhaseReconnecting && !s.netLost:
			st.Phase = model.PhaseConnected
			changed = true
		case state == coreConnecting && st.Phase == model.PhaseConnected && streams == 0:
			st.Phase = model.PhaseReconnecting
			changed = true
		}
		return changed
	})
}

// SetVKSession отдаёт ядру куки и User-Agent после входа в VK. Работает и без подключения:
// ядро сохраняет сессию на диск. Куки не попадают ни в журнал, ни в ошибку.
func (e *Engine) SetVKSession(v model.VKSession) error {
	err := e.d.Core.SetVKSession(v.Cookies, v.UserAgent)
	e.refreshVKSession()
	if err != nil {
		e.logf(levelWarn, "ядро не приняло куки VK")
		return ErrVKCookies
	}
	e.logf(levelInfo, "сессия VK сохранена")
	return nil
}

// CancelVKAuth прерывает ожидание входа в VK: окно входа закрыли. Ядро завершит
// подключение ошибкой, её покажет OnCoreState.
func (e *Engine) CancelVKAuth() {
	e.d.Core.CancelVKAuth()
	e.logf(levelInfo, "вход в VK отменён")
}

// ClearVKSession стирает сохранённую сессию VK.
func (e *Engine) ClearVKSession() error {
	err := e.d.Core.ClearVKSession()
	e.refreshVKSession()
	if err != nil {
		return err
	}
	e.logf(levelInfo, "сессия VK удалена")
	return nil
}

// refreshVKSession спрашивает ядро о сессии VK и сообщает статус, если признак сменился.
// Ядро может читать диск, поэтому mu на время вопроса не держится.
func (e *Engine) refreshVKSession() {
	e.vkMu.Lock()
	defer e.vkMu.Unlock()
	has := e.d.Core.HasVKSession()
	e.update(func(*model.Status) bool {
		if e.vkSession == has {
			return false
		}
		e.vkSession = has
		return true
	})
}

// ArmBlock возвращает блокировку после падения службы: адаптера ещё нет, окно пришлёт профиль.
// Ждать профиль движок начинает и тогда, когда блокировка не встала. Вызывается только при
// старте службы, до того как канал начал принимать команды: статус заменяется целиком.
func (e *Engine) ArmBlock(o model.Options) error {
	e.ctl.Lock()
	defer e.ctl.Unlock()

	e.mu.Lock()
	busy := e.sess != nil
	e.mu.Unlock()
	if busy {
		return ErrBusy
	}
	var bypass []netip.Prefix
	if !o.TunnelOnly() {
		bypass = split.Compile(o.ActiveRules()).Prefixes
	}
	_, err := e.fwApply(firewall.Options{AllowLAN: o.AllowLAN, Bypass: bypass, KillSwitch: true})
	if err != nil {
		// Окно всё равно должно прислать профиль, иначе туннель не вернётся.
		e.logf(levelError, "блокировка не восстановлена: "+err.Error())
		e.update(func(st *model.Status) bool {
			st.AwaitingProfile = true
			return true
		})
		return err
	}
	e.update(func(st *model.Status) bool {
		*st = model.Status{Phase: model.PhaseBlocked, AwaitingProfile: true}
		return true
	})
	return nil
}

// AwaitProfile отмечает, что служба упала без kill switch и ждёт профиль от окна.
func (e *Engine) AwaitProfile() {
	e.ctl.Lock()
	defer e.ctl.Unlock()

	e.update(func(st *model.Status) bool {
		if e.sess != nil {
			return false
		}
		*st = model.Status{Phase: model.PhaseIdle, AwaitingProfile: true}
		return true
	})
}

// run - рабочий поток сессии. Успешное подключение ждёт здесь отмены.
func (e *Engine) run(s *session) {
	defer close(s.done)

	err := e.establish(s)
	if err == nil {
		// На шагах 3-5 NetworkChanged ничего не делает, а сеть могла смениться.
		e.followNetwork(s)
		if s.stopped() == nil {
			e.markConnected(s)
		}
		<-s.ctx.Done()
		err = context.Cause(s.ctx)
	}
	e.finish(s, err)
}

// establish проходит шаги 1-5 из раздела 5 спецификации.
func (e *Engine) establish(s *session) error {
	if err := e.prepare(s); err != nil {
		return err
	}
	if err := e.guardApps(s); err != nil {
		return err
	}
	if err := e.startCore(s); err != nil {
		return err
	}
	if err := e.openTunnel(s); err != nil {
		return err
	}
	if err := e.applyNetwork(s); err != nil {
		return err
	}
	if err := e.settleBlock(s); err != nil {
		return err
	}
	// Последняя проверка отмены позади. Сбой раньше этой строки это сбой подключения, он не
	// оставляет новой блокировки. Дальше блокировка зависит только от выбора в подключении.
	e.mu.Lock()
	s.holdBlock = s.req.Options.Blocks()
	s.kill = s.holdBlock
	apps := len(s.apps) > 0
	e.mu.Unlock()
	if !s.holdBlock && !apps {
		e.fwClear() // блокировка от прошлого подключения
	}
	return nil
}

// guardApps - начало сеанса: программам из списка закрывается всё, кроме loopback, ещё до
// ядра и адаптера. Блокировка от прошлого подключения или от ArmBlock остаётся, свой kill
// switch подключение включит только на шаге 5: иначе сеть пропала бы на время разрешения
// доменов. Программы без файла пропускаются с предупреждением, один раз за сеанс.
func (e *Engine) guardApps(s *session) error {
	e.mu.Lock()
	s.kill = s.holdBlock
	opts := s.firewallOptions()
	e.mu.Unlock()
	if len(opts.Apps) == 0 {
		return nil
	}
	s.push(func() {
		if !s.keepBlock {
			e.fwDisable()
		}
	})
	skipped, err := e.fwApply(opts)
	if err != nil {
		return failed(model.ErrAdapter, err)
	}
	for _, path := range skipped {
		e.warn(model.WarnAppSkipped, path)
		e.logf(levelWarn, "программа пропущена (файл не найден): "+path)
	}
	return s.stopped()
}

// settleBlock снимает чужой kill switch после успеха шага 5, когда подключение началось
// под блокировкой, а в нём самом kill switch выключен. Блок программ остаётся. Без программ
// сессию целиком снимает fwClear.
func (e *Engine) settleBlock(s *session) error {
	e.mu.Lock()
	need := !s.req.Options.Blocks() && s.kill && len(s.apps) > 0
	if need {
		s.kill = false
	}
	opts := s.firewallOptions()
	e.mu.Unlock()
	if !need {
		return nil
	}
	if _, err := e.fwApply(opts); err != nil {
		return failed(model.ErrAdapter, err)
	}
	return nil
}

// prepare - шаг 1: проверка профиля и правил. Служба не доверяет данным окна.
func (e *Engine) prepare(s *session) error {
	p := s.req.Profile
	if missing := p.Missing(); len(missing) > 0 {
		return &failure{code: model.ErrBadProfile, msg: fmt.Sprintf("в профиле нет полей %v", missing)}
	}
	cfg, err := wgconf.ParseForTunnel(p.WGConfig, p.MTU)
	if err != nil {
		return &failure{code: model.ErrBadProfile, msg: configMask(p.WGConfig).Mask(err.Error())}
	}
	rules := split.Compile(s.req.Options.ActiveRules())
	// Программы проверяются заново: служба не доверяет окну.
	apps, err := split.CleanApps(s.req.Options.Apps)
	if err != nil {
		return &failure{code: model.ErrBadProfile, msg: "список программ: " + err.Error()}
	}
	active := model.Options{Apps: apps}.ActiveApps()

	e.mu.Lock()
	e.mask = secretmask.ForProfile(p, cfg)
	s.cfg, s.rules, s.apps = cfg, rules, active
	e.mu.Unlock()

	for _, skip := range rules.Skipped {
		e.warn(model.WarnRuleSkipped, skip.Rule.Value)
		e.logf(levelWarn, "правило пропущено ("+skip.Reason+"): "+skip.Rule.Value)
	}
	// Когда через туннель идёт только список, DNS остаётся системным, и конфиг его не задаёт.
	if len(cfg.DNS) == 0 && !s.req.Options.TunnelOnly() {
		e.warn(model.WarnNoDNS, "")
		e.logf(levelWarn, "в конфиге нет DNS, остаётся системный")
	}
	return nil
}

// configMask прячет длинные слова конфига, который не разобрался. Ключей из него Masker
// не знает, а текст ошибки цитирует строку, и в ней может быть ключ. Часть ошибок разбора
// цитирует её в нижнем регистре.
func configMask(text string) *secretmask.Masker {
	var secrets []string
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || r == '=' }) {
		if len(w) >= minConfigToken {
			secrets = append(secrets, w, strings.ToLower(w))
		}
	}
	return secretmask.New(secrets...)
}

// startCore - шаги 2 и 3: физический интерфейс, защита сокетов, запуск ядра и ожидание.
func (e *Engine) startCore(s *session) error {
	if err := s.stopped(); err != nil {
		return err
	}
	listen, err := e.d.FreePort()
	if err != nil {
		return failed(model.ErrCore, err)
	}
	ph, err := e.d.Net.FindPhysical(0)
	if errors.Is(err, netcfg.ErrNoNetwork) {
		return failed(model.ErrNoNetwork, err)
	}
	if err != nil {
		return failed(model.ErrCore, err)
	}
	// DNS соседнего TUN отдаёт подставные адреса, туннель их отбросит: интернет пропадёт.
	// Отказ до запуска ядра, сеть и блокировка остаются нетронутыми.
	if name, found := e.d.Net.FakeIPTunnel(0); found {
		return &failure{code: model.ErrFakeIPDNS, msg: name}
	}
	if name, found := e.d.Net.OtherTunnel(0); found {
		e.warn(model.WarnOtherVPN, name)
		e.logf(levelWarn, "маршрут по умолчанию держит другой VPN: "+name)
	}
	e.d.Protect.SetInterface(ph.Index4, ph.Index6)

	// События ядра могут обогнать возврат Start, поэтому приём открывается раньше.
	e.mu.Lock()
	s.ph, s.listen = ph, listen
	s.listening = true
	e.mu.Unlock()

	if err := e.d.Core.Start(s.req.Profile, listen); err != nil {
		return failed(e.d.Classify(err.Error()), err)
	}
	s.push(e.d.Core.Stop)
	e.logf(levelInfo, "ядро запущено, ждём потоки")
	return e.waitCore(s)
}

// waitCore ждёт connected. Пока идёт вход в VK, таймаут стоит, после входа идёт заново.
func (e *Engine) waitCore(s *session) error {
	timer := time.NewTimer(e.d.CoreTimeout)
	defer timer.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return context.Cause(s.ctx)
		case <-s.coreUp:
			return nil
		case <-s.vkLogin:
			if !e.vkLoginOpen() {
				timer.Reset(e.d.CoreTimeout)
			}
		case <-timer.C:
			if !e.vkLoginOpen() {
				return &failure{code: model.ErrServerSilent, msg: "ядро не подняло потоки за отведённое время"}
			}
		}
	}
}

func (e *Engine) vkLoginOpen() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.st.Phase == model.PhaseVKLogin
}

// openTunnel - шаг 4: адаптер, адрес, устройство WireGuard и первое рукопожатие.
func (e *Engine) openTunnel(s *session) error {
	if err := s.stopped(); err != nil {
		return err
	}
	dev, err := e.d.Tunnels.Open(s.cfg, s.listen)
	if err != nil {
		return failed(model.ErrAdapter, err)
	}
	s.push(dev.Close)
	luid := dev.LUID()

	e.mu.Lock()
	s.dev, s.luid = dev, luid
	e.mu.Unlock()

	if err := e.d.Net.ConfigureInterface(luid, s.cfg.Addresses, s.cfg.MTU); err != nil {
		return failed(model.ErrAdapter, err)
	}
	if err := s.stopped(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, e.d.HandshakeTimeout)
	defer cancel()
	err = dev.WaitHandshake(ctx)
	if stop := s.stopped(); stop != nil {
		return stop
	}
	if err != nil {
		return failed(model.ErrNoHandshake, err)
	}
	return nil
}

// applyNetwork - шаг 5: домены, блокировка, обход, маршруты и DNS. Домены разрешаются раньше
// блокировки: она сразу получает все адреса, а интернет не отрезан на время ожидания DNS.
// Сбой любой части, включая блокировку, это сбой подключения: без блокировки туннель не
// поднимается. Обратные операции кладутся до вызова, потому что SetBypass и
// ApplyTunnelRoutes при ошибке могут оставить часть маршрутов.
//
// Когда через туннель идёт только список, в туннель ведут только его маршруты, а DNS
// остаётся системным: адреса доменов служба узнаёт у него же, и браузер получает те же.
func (e *Engine) applyNetwork(s *session) error {
	if err := s.stopped(); err != nil {
		return err
	}
	s.push(func() {
		if !s.keepBlock {
			e.fwDisable()
		}
	})
	if err := e.resolveDomains(s); err != nil {
		return err
	}
	e.startProxy(s)

	e.mu.Lock()
	s.kill = s.kill || s.req.Options.Blocks()
	opts := s.firewallOptions()
	e.mu.Unlock()
	if s.req.Options.Blocks() || len(opts.Apps) > 0 {
		if _, err := e.fwApply(opts); err != nil {
			return failed(model.ErrAdapter, err)
		}
		if err := s.stopped(); err != nil {
			return err
		}
	}

	s.push(func() { e.logFailure("снятие маршрутов обхода", e.d.Net.ClearBypass()) })
	if err := e.d.Net.SetBypass(s.ph, opts.Bypass); err != nil {
		return failed(model.ErrAdapter, err)
	}
	if err := s.stopped(); err != nil {
		return err
	}

	s.push(func() { e.logFailure("снятие маршрутов туннеля", e.d.Net.ClearTunnel(s.luid)) })
	e.mu.Lock()
	proxied := s.proxy != nil
	e.mu.Unlock()
	if s.req.Options.TunnelOnly() {
		if err := e.routeListed(s); err != nil {
			return failed(model.ErrAdapter, err)
		}
		if proxied {
			if err := e.d.Net.SetTunnelDNS(s.luid, []netip.Addr{proxyDNS}); err != nil {
				e.warn(model.WarnDNSProxy, err.Error())
				e.logf(levelWarn, "DNS адаптера туннеля не задан: "+err.Error())
			}
		}
	} else {
		dns := s.cfg.DNS
		if proxied {
			dns = []netip.Addr{proxyDNS}
		}
		if err := e.d.Net.ApplyTunnelRoutes(s.luid, s.cfg.AllowedPrefixes(), dns); err != nil {
			return failed(model.ErrAdapter, err)
		}
	}
	if err := s.stopped(); err != nil {
		return err
	}
	if proxied {
		e.directSystemDNS(s)
	}
	return s.stopped()
}

// directSystemDNS направляет все имена системы в прокси правилом NRPT: иначе Windows
// параллельно спрашивала бы и DNS физической сети. Сбой не срывает подключение: остаётся DNS
// адаптера. Снятие кладётся на стек отката до записи.
func (e *Engine) directSystemDNS(s *session) {
	s.push(func() { e.logFailure("снятие правила NRPT", e.d.Net.RemoveNRPT()) })
	if err := e.d.Net.AddNRPT(proxyDNS); err != nil {
		e.warn(model.WarnDNSProxy, err.Error())
		e.logf(levelWarn, "правило NRPT не записано, DNS сети может спрашиваться мимо прокси: "+err.Error())
	}
}

// routeListed ведёт список в туннель, когда через туннель идёт только он. В остальных режимах
// ничего не делает. Маршруты только добавляются, поэтому повтор безопасен.
func (e *Engine) routeListed(s *session) error {
	if !s.req.Options.TunnelOnly() {
		return nil
	}
	e.mu.Lock()
	listed := s.listed()
	if s.proxy != nil {
		// Сокеты прокси к DNS конфига привязаны к адаптеру, но маршрута по умолчанию в нём нет:
		// маршрут на сам DNS не даёт им зависеть от того, отправит ли Windows пакет без него.
		for _, d := range s.cfg.DNS {
			if p := netip.PrefixFrom(d, d.BitLen()); !slices.Contains(listed, p) {
				listed = append(listed, p)
			}
		}
	}
	e.mu.Unlock()
	return e.d.Net.AddTunnelRoutes(s.luid, listed)
}

// resolveDomains разрешает домены одновременно, каждый отдельным вызовом: иначе один долгий
// домен задержал бы подключение, а неразрешённый нельзя было бы назвать в предупреждении.
// Предупреждения и адреса идут в порядке правил.
func (e *Engine) resolveDomains(s *session) error {
	answers := e.lookupDomains(s, s.ph)
	if err := s.stopped(); err != nil {
		return err
	}
	for i, addrs := range answers {
		if len(addrs) == 0 {
			domain := s.rules.Domains[i]
			e.warn(model.WarnDomainUnresolved, domain)
			e.logf(levelWarn, "домен не разрешился: "+domain)
			continue
		}
		e.mu.Lock()
		s.addResolved(addrs)
		e.mu.Unlock()
	}
	return nil
}

// lookupDomains спрашивает адреса всех доменов одновременно, ответы идут в порядке правил.
func (e *Engine) lookupDomains(s *session, ph model.Physical) [][]netip.Addr {
	answers := make([][]netip.Addr, len(s.rules.Domains))
	var wg sync.WaitGroup
	for i, domain := range s.rules.Domains {
		wg.Go(func() { answers[i] = e.d.Resolver.Resolve(s.ctx, []string{domain}, ph) })
	}
	wg.Wait()
	return answers
}

// markConnected - шаг 6. Вход в VK, если идёт, остаётся на экране. Потоки могли упасть, пока шли
// шаги 4 и 5: тогда это уже Reconnecting.
func (e *Engine) markConnected(s *session) {
	now := e.d.Now()
	e.update(func(st *model.Status) bool {
		s.established = true
		s.domainsAt = now
		if st.Phase != model.PhaseVKLogin {
			st.Phase = s.restingPhase(st.Streams)
		}
		return true
	})
	e.logf(levelInfo, "подключено")
}

// finish откатывает всё сделанное и выставляет итог сбоя. Итог отмены по команде
// выставляет Disconnect, ему ещё снимать блокировку.
func (e *Engine) finish(s *session, err error) {
	// Сбой подключения не отменял ctx сессии: опоздавшая партия адресов из DNS поставила бы
	// маршруты после отката. Отменённую сессию повторная отмена не меняет.
	s.cancel(err)
	var f *failure
	isFailure := errors.As(err, &f)
	s.keepBlock = isFailure && s.holdBlock

	e.mu.Lock()
	s.listening = false
	e.mu.Unlock()

	s.netMu.Lock()
	for _, undo := range slices.Backward(s.undo) {
		undo()
	}
	s.netMu.Unlock()

	if !isFailure {
		e.update(func(*model.Status) bool {
			e.sess = nil
			return false
		})
		return
	}
	e.logf(levelError, "подключение прервано: "+f.Error())
	detail := e.detailFor(f)
	e.update(func(st *model.Status) bool {
		e.sess = nil
		phase := model.PhaseError
		if s.keepBlock {
			phase = model.PhaseBlocked
		}
		*st = model.Status{
			Phase: phase, Code: f.code, Detail: detail,
			ProfileID: st.ProfileID, Warnings: st.Warnings,
		}
		return true
	})
}

// detailFor даёт текст ошибки для кодов без постоянного текста в окне.
func (e *Engine) detailFor(f *failure) string {
	switch f.code {
	case model.ErrAdapter, model.ErrCore, model.ErrBadProfile, model.ErrFakeIPDNS:
		return e.masked(f.msg)
	default:
		return ""
	}
}

// fwInstall выполняет Enable или Update и отмечает, что установка идёт. Вызывается под fwMu.
func (e *Engine) fwInstall(call func(firewall.Options) ([]string, error), o firewall.Options) ([]string, error) {
	e.fwBusy.Store(true)
	defer e.fwBusy.Store(false)
	return call(o)
}

// fwApply ставит сессию, а если она уже стоит, обновляет её. Возвращает программы,
// пропущенные без файла.
func (e *Engine) fwApply(o firewall.Options) ([]string, error) {
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	if e.fwOn {
		return e.fwInstall(e.d.FW.Update, o)
	}
	skipped, err := e.fwInstall(e.d.FW.Enable, o)
	if err != nil {
		return nil, err
	}
	e.fwOn = true
	return skipped, nil
}

// fwRefresh обновляет разрешения стоящей блокировки. Снятую не трогает: опоздавшее
// обновление иначе вернуло бы её, Update при выключенной блокировке работает как Enable.
func (e *Engine) fwRefresh(o firewall.Options) error {
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	if !e.fwOn {
		return nil
	}
	_, err := e.fwInstall(e.d.FW.Update, o)
	return err
}

// fwDisable снимает блокировку. Снятие без блокировки безопасно.
func (e *Engine) fwDisable() {
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	e.d.FW.Disable()
	e.fwOn = false
}

// fwClear снимает блокировку, только если она стоит.
func (e *Engine) fwClear() {
	e.fwMu.Lock()
	defer e.fwMu.Unlock()
	if e.fwOn {
		e.d.FW.Disable()
		e.fwOn = false
	}
}

// update меняет статус и, если fn вернула true, сообщает новый снимок. notifyMu держит
// порядок сообщений. Внутри fn mu занят: зависимости из неё не вызываются. OnChange
// вызывается без mu, поэтому может читать Status, но не менять состояние движка.
func (e *Engine) update(fn func(*model.Status) bool) {
	e.notifyMu.Lock()
	defer e.notifyMu.Unlock()

	e.mu.Lock()
	changed := fn(&e.st)
	snap := e.snapshot()
	e.mu.Unlock()

	if changed {
		e.d.OnChange(snap)
	}
}

// snapshot копирует статус. Вызывается под mu.
func (e *Engine) snapshot() model.Status {
	st := e.st
	st.Warnings = slices.Clone(e.st.Warnings)
	st.VKSession = e.vkSession
	return st
}

func (e *Engine) warn(code model.WarningCode, value string) {
	e.update(func(st *model.Status) bool {
		st.Warnings = append(st.Warnings, model.Warning{Code: code, Value: value})
		return true
	})
}

func (e *Engine) masked(s string) string {
	e.mu.Lock()
	m := e.mask
	e.mu.Unlock()
	return m.Mask(s)
}

// MaskLog прячет секреты подключения в строке, которая идёт в журнал мимо движка: от ядра
// или устройства WireGuard. Пока подключений не было, строка не меняется. Masker прошлого
// подключения остаётся: опоздавшая строка ядра может нести его секреты.
func (e *Engine) MaskLog(s string) string { return e.masked(s) }

// logf пишет в журнал. Текст проходит через Masker, другого пути в журнал нет.
func (e *Engine) logf(level, msg string) {
	e.d.Logf(level, e.masked(msg))
}

// logFailure пишет ошибку обратной операции. Откат идёт дальше: чем больше снято, тем лучше.
func (e *Engine) logFailure(what string, err error) {
	if err != nil {
		e.logf(levelWarn, what+": "+err.Error())
	}
}
