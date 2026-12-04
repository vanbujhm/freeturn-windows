package main

import (
	"context"
	"errors"
	"sync"

	"github.com/vanbujhm/freeturn-windows/internal/model"
	"github.com/vanbujhm/freeturn-windows/internal/vklogin"
)

// Тексты журнала окна о входе в VK. Подробностей вывода окна входа в них нет.
const (
	logVKLoginFailed    = "окно входа в VK не открылось"
	logWebView2Missing  = "Для входа в VK нужен WebView2 Runtime"
	logVKLoginCancelled = "вход в VK не выполнен"
	logVKSessionFailed  = "не удалось передать службе вход в VK: "
)

// vkLogin запускает окно входа в VK, одно за раз. Подключение, кнопка в настройках и
// запасной путь могут попросить вход одновременно: все ждут одно окно и получают один
// результат.
type vkLogin struct {
	run func(context.Context) (vklogin.Result, error)

	mu     sync.Mutex
	cur    *loginFlight
	closed bool // программа выходит, новых окон не будет
}

// loginFlight - один запуск окна входа. res и err заполнены, когда закрыт done.
type loginFlight struct {
	cancel context.CancelFunc
	done   chan struct{}
	res    vklogin.Result
	err    error
}

func newVKLogin(run func(context.Context) (vklogin.Result, error)) *vkLogin {
	return &vkLogin{run: run}
}

// Do открывает окно входа или присоединяется к уже открытому и ждёт его результат. ctx
// отменяет только ожидание этого вызова: окно остаётся для остальных, закрывает его Stop.
func (l *vkLogin) Do(ctx context.Context) (vklogin.Result, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return vklogin.Result{}, context.Canceled
	}
	f := l.cur
	if f == nil {
		runCtx, cancel := context.WithCancel(context.Background())
		f = &loginFlight{cancel: cancel, done: make(chan struct{})}
		l.cur = f
		go l.fly(runCtx, f)
	}
	l.mu.Unlock()
	select {
	case <-f.done:
		return f.res, f.err
	case <-ctx.Done():
		return vklogin.Result{}, ctx.Err()
	}
}

func (l *vkLogin) fly(ctx context.Context, f *loginFlight) {
	res, err := l.run(ctx)
	f.cancel()
	l.mu.Lock()
	f.res, f.err = res, err
	if l.cur == f {
		l.cur = nil
	}
	l.mu.Unlock()
	close(f.done)
}

// Stop закрывает идущее окно входа: его ждущие получают ошибку отмены. Следующий Do
// откроет новое окно, не дожидаясь, пока старый процесс завершится.
func (l *vkLogin) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cur != nil {
		l.cur.cancel()
		l.cur = nil
	}
}

// Close - Stop при выходе из программы: закрывает идущее окно и не даёт открыть новое тем,
// кто ещё не дошёл до Do.
func (l *vkLogin) Close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.Stop()
}

// vkLoginWatcher - запасной путь: смотрит на поток состояний службы. Фаза стала vk_login
// (куки не подошли посреди работы) - открывает окно входа и отдаёт куки службе, без входа
// отменяет ожидание. Фаза ушла из vk_login (отключение, обрыв службы) - закрывает окно.
type vkLoginWatcher struct {
	login *vkLogin
	svc   Service
	logf  func(string)

	mu     sync.Mutex
	active bool   // фаза vk_login, окно запущено наблюдателем
	gen    uint64 // номер захода в фазу: результат прошлого захода не применяется
	wg     sync.WaitGroup
}

// Update получает каждое состояние службы, при обрыве службы - пустое. Вызывается из
// потока событий, поэтому окно ждётся в отдельной горутине.
func (w *vkLoginWatcher) Update(st model.Status) {
	w.mu.Lock()
	defer w.mu.Unlock()
	in := st.Phase == model.PhaseVKLogin
	switch {
	case in && !w.active:
		w.active = true
		w.gen++
		w.wg.Add(1)
		go w.signIn(w.gen)
	case !in && w.active:
		w.active = false
		w.login.Stop()
	}
}

func (w *vkLoginWatcher) signIn(gen uint64) {
	defer w.wg.Done()
	res, err := w.login.Do(context.Background())
	w.mu.Lock()
	current := w.active && w.gen == gen
	w.mu.Unlock()
	if !current {
		// Фаза уже ушла из vk_login: служба вход не ждёт, отменять нечего.
		return
	}
	if err == nil {
		if serr := w.svc.SetVKSession(model.VKSession{Cookies: res.Cookies, UserAgent: res.UserAgent}); serr != nil {
			// Текст службы может цитировать запрос, в журнал идёт постоянный.
			w.logf(logVKSessionFailed + errText(serviceError(serr)))
		}
		return
	}
	switch {
	case errors.Is(err, vklogin.ErrCancelled):
		w.logf(logVKLoginCancelled)
	case errors.Is(err, vklogin.ErrWebView2Missing):
		w.logf(logWebView2Missing)
	default:
		w.logf(logVKLoginFailed)
	}
	_ = w.svc.CancelVKAuth()
}

// wait ждёт горутины входа. Нужен тестам.
func (w *vkLoginWatcher) wait() { w.wg.Wait() }
