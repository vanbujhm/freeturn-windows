package main

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vanbujhm/freeturn-windows/internal/model"
	"github.com/vanbujhm/freeturn-windows/internal/vklogin"
)

// blockingRun - окно входа без процесса: сообщает о запуске в started и ждёт release или
// отмены ctx. Отмену записывает в cancelled.
type blockingRun struct {
	calls     atomic.Int32
	started   chan struct{}
	release   chan struct{}
	cancelled atomic.Bool
	result    vklogin.Result
	err       error
}

func newBlockingRun() *blockingRun {
	return &blockingRun{started: make(chan struct{}, 8), release: make(chan struct{})}
}

func (r *blockingRun) run(ctx context.Context) (vklogin.Result, error) {
	r.calls.Add(1)
	r.started <- struct{}{}
	select {
	case <-r.release:
		return r.result, r.err
	case <-ctx.Done():
		r.cancelled.Store(true)
		return vklogin.Result{}, ctx.Err()
	}
}

func waitStarted(t *testing.T, r *blockingRun) {
	t.Helper()
	select {
	case <-r.started:
	case <-time.After(5 * time.Second):
		t.Fatal("окно входа не запущено")
	}
}

func TestVKLoginSingleFlight(t *testing.T) {
	r := newBlockingRun()
	r.result = vklogin.Result{Cookies: testCookies, UserAgent: "FakeAgent/1.0"}
	l := newVKLogin(r.run)

	var wg sync.WaitGroup
	var got [2]vklogin.Result
	var errs [2]error
	do := func(i int) {
		defer wg.Done()
		got[i], errs[i] = l.Do(context.Background())
	}
	wg.Add(2)
	go do(0)
	waitStarted(t, r)
	go do(1)
	// Второй вызов должен успеть присоединиться к идущему входу.
	time.Sleep(100 * time.Millisecond)
	close(r.release)
	wg.Wait()

	if n := r.calls.Load(); n != 1 {
		t.Fatalf("окно входа запущено %d раз", n)
	}
	for i := range got {
		if errs[i] != nil || got[i] != r.result {
			t.Fatalf("вызов %d: %+v, %v", i, got[i], errs[i])
		}
	}
}

// Отмена ctx одного вызова прекращает только его ожидание, вход идёт дальше.
func TestVKLoginCallerCancelOnlyStopsWait(t *testing.T) {
	r := newBlockingRun()
	r.result = vklogin.Result{Cookies: testCookies}
	l := newVKLogin(r.run)

	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := l.Do(ctx)
		first <- err
	}()
	waitStarted(t, r)
	second := make(chan vklogin.Result, 1)
	go func() {
		res, _ := l.Do(context.Background())
		second <- res
	}()
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("отменённый вызов вернул %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if r.cancelled.Load() {
		t.Fatal("отмена ожидания закрыла окно входа")
	}
	close(r.release)
	if res := <-second; res != r.result {
		t.Fatalf("второй вызов получил %+v", res)
	}
}

func TestVKLoginStopKills(t *testing.T) {
	r := newBlockingRun()
	l := newVKLogin(r.run)
	done := make(chan error, 1)
	go func() {
		_, err := l.Do(context.Background())
		done <- err
	}()
	waitStarted(t, r)
	l.Stop()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Do после Stop вернул успех")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Do не вернулся после Stop")
	}
	if !r.cancelled.Load() {
		t.Fatal("Stop не отменил ctx окна входа")
	}
	l.Stop() // без идущего входа безопасно
}

// logLines собирает строки журнала наблюдателя.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) add(s string) {
	l.mu.Lock()
	l.lines = append(l.lines, s)
	l.mu.Unlock()
}

func (l *logLines) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.lines)
}

func newWatcher(run func(context.Context) (vklogin.Result, error)) (*vkLoginWatcher, *fakeService, *logLines) {
	svc := &fakeService{}
	logs := &logLines{}
	return &vkLoginWatcher{login: newVKLogin(run), svc: svc, logf: logs.add}, svc, logs
}

var vkPhase = model.Status{Phase: model.PhaseVKLogin}

func TestWatcherLogsInOnPhase(t *testing.T) {
	r := newBlockingRun()
	r.result = vklogin.Result{Cookies: testCookies, UserAgent: "FakeAgent/1.0"}
	w, svc, _ := newWatcher(r.run)
	w.Update(vkPhase) // не ждёт окна: иначе тест повис бы здесь
	waitStarted(t, r)
	close(r.release)
	w.wait()
	want := model.VKSession{Cookies: testCookies, UserAgent: "FakeAgent/1.0"}
	if len(svc.vkSessions) != 1 || svc.vkSessions[0] != want || svc.vkCancels != 0 {
		t.Fatalf("вызовы службы %v, сессии %+v", svc.calls, svc.vkSessions)
	}
}

func TestWatcherCancelsOnNoLogin(t *testing.T) {
	r := newBlockingRun()
	r.err = vklogin.ErrCancelled
	w, svc, _ := newWatcher(r.run)
	w.Update(vkPhase)
	waitStarted(t, r)
	close(r.release)
	w.wait()
	if !slices.Equal(svc.calls, []string{"cancel"}) {
		t.Fatalf("вызовы службы %v", svc.calls)
	}
}

func TestWatcherWebView2Missing(t *testing.T) {
	r := newBlockingRun()
	r.err = vklogin.ErrWebView2Missing
	w, svc, logs := newWatcher(r.run)
	w.Update(vkPhase)
	waitStarted(t, r)
	close(r.release)
	w.wait()
	if !slices.Equal(svc.calls, []string{"cancel"}) {
		t.Fatalf("вызовы службы %v", svc.calls)
	}
	if !slices.Contains(logs.get(), "Для входа в VK нужен WebView2 Runtime") {
		t.Fatalf("журнал %q", logs.get())
	}
}

// Сбой окна: ожидание входа отменяется, в журнале постоянная строка без подробностей.
func TestWatcherRunFailed(t *testing.T) {
	r := newBlockingRun()
	r.err = errors.New("окно входа в VK: подробность-вывода")
	w, svc, logs := newWatcher(r.run)
	w.Update(vkPhase)
	waitStarted(t, r)
	close(r.release)
	w.wait()
	if !slices.Equal(svc.calls, []string{"cancel"}) {
		t.Fatalf("вызовы службы %v", svc.calls)
	}
	if !slices.Equal(logs.get(), []string{"окно входа в VK не открылось"}) {
		t.Fatalf("журнал %q", logs.get())
	}
}

func TestWatcherStopsOnPhaseLeave(t *testing.T) {
	r := newBlockingRun()
	w, svc, _ := newWatcher(r.run)
	w.Update(vkPhase)
	waitStarted(t, r)
	w.Update(model.Status{Phase: model.PhaseIdle})
	w.wait()
	if !r.cancelled.Load() {
		t.Fatal("окно входа не закрыто после выхода из фазы")
	}
	if len(svc.calls) != 0 {
		t.Fatalf("после выхода из фазы служба получила %v", svc.calls)
	}

	// Служба пропала: та же остановка.
	r2 := newBlockingRun()
	w2, svc2, _ := newWatcher(r2.run)
	w2.Update(vkPhase)
	waitStarted(t, r2)
	w2.Update(model.Status{})
	w2.wait()
	if !r2.cancelled.Load() || len(svc2.calls) != 0 {
		t.Fatalf("обрыв службы: отмена %v, вызовы %v", r2.cancelled.Load(), svc2.calls)
	}
}

func TestWatcherNoDoubleStart(t *testing.T) {
	r := newBlockingRun()
	r.result = vklogin.Result{Cookies: testCookies}
	w, svc, _ := newWatcher(r.run)
	w.Update(vkPhase)
	w.Update(vkPhase)
	waitStarted(t, r)
	w.Update(vkPhase)
	close(r.release)
	w.wait()
	if n := r.calls.Load(); n != 1 {
		t.Fatalf("окно входа запущено %d раз", n)
	}
	if len(svc.vkSessions) != 1 {
		t.Fatalf("SetVKSession вызван %d раз", len(svc.vkSessions))
	}
}

// После выхода из фазы и возвращения в неё окно открывается снова.
func TestWatcherRestartsOnNextPhase(t *testing.T) {
	r := newBlockingRun()
	r.result = vklogin.Result{Cookies: testCookies}
	w, svc, _ := newWatcher(r.run)
	w.Update(vkPhase)
	waitStarted(t, r)
	w.Update(model.Status{Phase: model.PhaseError})
	w.Update(vkPhase)
	waitStarted(t, r)
	close(r.release)
	w.wait()
	if n := r.calls.Load(); n != 2 {
		t.Fatalf("окно входа запущено %d раз", n)
	}
	if len(svc.vkSessions) != 1 || svc.vkCancels != 0 {
		t.Fatalf("вызовы службы %v", svc.calls)
	}
}
