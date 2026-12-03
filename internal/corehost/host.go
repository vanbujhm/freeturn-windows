package corehost

import (
	"net/netip"

	"github.com/samosvalishe/free-turn-proxy/mobile"

	"github.com/vanbujhm/freeturn-windows/internal/model"
)

// Sink - приёмник событий ядра (состояние, журнал, вход в VK).
type Sink = mobile.EventSink

// Host управляет единственной сессией ядра. Состояние ядра глобально,
// поэтому в процессе живёт один Host.
type Host struct {
	debug bool
}

// New задаёт каталог состояния, приёмник событий и защиту сокетов ядра. debug включает строки
// ядра уровня debug. Вызывается один раз за процесс.
func New(stateDir string, sink Sink, protector mobile.Protector, debug bool) *Host {
	mobile.SetStateDir(stateDir)
	mobile.SetEventSink(sink)
	mobile.SetProtect(protector)
	return &Host{debug: debug}
}

// Start запускает ядро для профиля: UDP-релей слушает listen, WireGuard подключается к нему.
func (h *Host) Start(p model.Profile, listen netip.AddrPort) error {
	cfg, err := h.config(p, listen)
	if err != nil {
		return err
	}
	return mobile.Start(cfg)
}

func (h *Host) config(p model.Profile, listen netip.AddrPort) (string, error) {
	return BuildConfigJSON(p, listen, h.debug)
}

// SetVKSession передаёт ядру куки учётной записи VK и User-Agent окна входа. Ошибка разбора
// не содержит самих куки.
func (h *Host) SetVKSession(cookies, userAgent string) error {
	return mobile.SetVKSession(cookies, userAgent)
}

// CancelVKAuth отменяет ожидание входа в VK.
func (h *Host) CancelVKAuth() { mobile.CancelVKAuth() }

// ClearVKSession стирает сохранённую сессию VK.
func (h *Host) ClearVKSession() error { return mobile.ClearVKSession() }

// HasVKSession сообщает, есть ли сохранённая сессия VK.
func (h *Host) HasVKSession() bool { return mobile.HasVKSession() }

// Stop останавливает ядро и ждёт освобождения ресурсов.
func (h *Host) Stop() { mobile.Stop() }

// Reconnect пересоздаёт TURN-аллокации, не трогая туннель.
func (h *Host) Reconnect() { mobile.Reconnect() }

// Wake форсирует пересоздание аллокаций после пробуждения системы.
func (h *Host) Wake() { mobile.Wake() }

// Rates возвращает суммарный и текущий трафик ядра в байтах и байтах в секунду.
func (h *Host) Rates() (txTotal, rxTotal, txRate, rxRate int64) {
	s := mobile.GetState()
	return s.TxTotal, s.RxTotal, s.TxRate, s.RxRate
}
