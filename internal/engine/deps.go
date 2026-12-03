package engine

import (
	"context"
	"net/netip"
	"time"

	"github.com/vanbujhm/freeturn-windows/internal/dnsproxy"
	"github.com/vanbujhm/freeturn-windows/internal/firewall"
	"github.com/vanbujhm/freeturn-windows/internal/model"
	"github.com/vanbujhm/freeturn-windows/internal/tunnel"
	"github.com/vanbujhm/freeturn-windows/internal/wgconf"
)

// Core управляет ядром. Start возвращается сразу, состояние приходит в OnCoreState.
type Core interface {
	Start(p model.Profile, listen netip.AddrPort) error
	Stop()
	Reconnect()
	Wake()
	Rates() (txTotal, rxTotal, txRate, rxRate int64)
	// SetVKSession сохраняет сессию VK и отдаёт её ядру, если оно ждёт входа. Ошибка разбора
	// может цитировать куки.
	SetVKSession(cookies, userAgent string) error
	// CancelVKAuth прерывает ожидание входа: ядро завершит подключение ошибкой.
	CancelVKAuth()
	ClearVKSession() error
	// HasVKSession может читать диск, поэтому под Engine.mu не вызывается.
	HasVKSession() bool
}

// TunnelDevice - работающее устройство WireGuard с адаптером.
type TunnelDevice interface {
	LUID() uint64
	WaitHandshake(ctx context.Context) error
	Stats() (tunnel.Stats, error)
	Close()
}

// Tunnels создаёт адаптер и устройство. Пир подключается к ep, локальному порту ядра.
type Tunnels interface {
	Open(cfg *wgconf.Config, ep netip.AddrPort) (TunnelDevice, error)
}

// Network меняет настройки сети Windows.
type Network interface {
	FindPhysical(exclude uint64) (model.Physical, error)
	ConfigureInterface(luid uint64, addrs []netip.Prefix, mtu int) error
	ApplyTunnelRoutes(luid uint64, allowed []netip.Prefix, dns []netip.Addr) error
	// AddTunnelRoutes добавляет в туннель маршруты к префиксам. Нужен, когда через туннель
	// идёт только список: маршрута по умолчанию тогда нет, DNS адаптеру не задаётся.
	AddTunnelRoutes(luid uint64, p []netip.Prefix) error
	ClearTunnel(luid uint64) error
	SetBypass(ph model.Physical, p []netip.Prefix) error
	ClearBypass() error
	OtherTunnel(exclude uint64) (string, bool)
	// FakeIPTunnel: туннельный адаптер (не exclude) с DNS в 198.18.0.0/15 (fake-ip Mihomo).
	FakeIPTunnel(exclude uint64) (string, bool)
	// BestRoute возвращает LUID интерфейса, через который Windows отправит пакет на dst, и
	// признак маршрута подключённой подсети (без шлюза).
	BestRoute(dst netip.Addr) (luid uint64, onLink bool, err error)
	// SetTunnelDNS задаёт DNS адаптеру туннеля без маршрутов: режим «только список» с прокси.
	SetTunnelDNS(luid uint64, dns []netip.Addr) error
	// AddNRPT направляет все имена системы на server правилом NRPT, RemoveNRPT его снимает.
	AddNRPT(server netip.Addr) error
	RemoveNRPT() error
}

// DNSProxy запускает DNS-прокси сеанса.
type DNSProxy interface {
	Start(dnsproxy.Config) (RunningProxy, error)
}

// RunningProxy - работающий прокси. Реализует *dnsproxy.Proxy.
type RunningProxy interface {
	SetUpstreams(dnsproxy.Upstreams)
	Close()
}

// Firewall ставит и снимает сессию брандмауэра: kill switch и блок программ. Движок не
// вызывает его методы одновременно, кроме одного случая: Disable во время установки, которая
// не кончилась за FirewallGrace. Enable и Update возвращают программы, пропущенные без файла.
type Firewall interface {
	Enable(firewall.Options) ([]string, error)
	Update(firewall.Options) ([]string, error)
	Disable()
}

// Protector выводит сокеты ядра мимо туннеля через физический интерфейс.
type Protector interface {
	SetInterface(index4, index6 uint32)
}

// Resolver разрешает домены через DNS физического интерфейса. Отмена ctx прерывает
// работу, домен без адресов просто не попадает в результат. Resolve вызывается одновременно
// из нескольких горутин.
type Resolver interface {
	Resolve(ctx context.Context, domains []string, ph model.Physical) []netip.Addr
}

// TunnelResolver разрешает домен через DNS-серверы конфига по сокетам, привязанным к адаптеру
// туннеля luid: запрос не выходит в физическую сеть открытым текстом.
type TunnelResolver interface {
	ResolveTunnel(ctx context.Context, domain string, luid uint64, servers []netip.Addr) []netip.Addr
}

// Deps - всё, что движок получает снаружи. OnChange и Logf необязательны, остальные поля
// нужны всегда. Нулевые таймауты заменяются значениями из спецификации. OnChange и Logf не
// должны блокироваться: OnChange вызывается и из потока событий ядра, а Logf ещё и под
// session.netMu, откат ждёт этот замок.
type Deps struct {
	Core     Core
	Tunnels  Tunnels
	Net      Network
	FW       Firewall
	Protect  Protector
	Resolver Resolver
	// TunnelResolver нужен проверке адреса. Без него имена, трафик которых идёт через туннель,
	// не разрешаются вовсе, а не уходят в физическую сеть.
	TunnelResolver TunnelResolver
	// DNSProxy запускает прокси сеанса. Без него подключение идёт по прежней схеме: доменные
	// правила только для заранее разрешённых имён, журнала запросов нет.
	DNSProxy DNSProxy
	// QueryLog - журнал запросов службы, переживает переподключения.
	QueryLog *dnsproxy.Log
	// TunnelIndexes даёт индексы IPv4 и IPv6 адаптера туннеля для привязки сокетов прокси.
	TunnelIndexes func(luid uint64) (index4, index6 uint32)

	FreePort func() (netip.AddrPort, error)
	// Classify переводит текст ошибки ядра в код. Служба передаёт corehost.Classify.
	Classify func(string) model.ErrorCode
	OnChange func(model.Status)
	Logf     func(level, msg string)
	Now      func() time.Time

	CoreTimeout, HandshakeTimeout time.Duration // 60 с и 20 с
	// FirewallGrace - сколько Disconnect ждёт идущий вызов брандмауэра, прежде чем снять
	// блокировку мимо него. 6 с: на 1 с больше срока начала транзакции WFP.
	FirewallGrace time.Duration
}

const (
	defaultCoreTimeout      = 60 * time.Second
	defaultHandshakeTimeout = 20 * time.Second
	defaultFirewallGrace    = 6 * time.Second
)
