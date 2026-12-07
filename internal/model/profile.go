// Package model содержит простые типы, которыми обмениваются окно, служба и ядро.
// Все поля открытые и годятся для JSON.
package model

import (
	"net/netip"
	"strings"
)

// Field называет обязательное поле профиля, которого не хватает для подключения.
type Field string

const (
	FieldCallLink Field = "callLink"
	FieldWGConfig Field = "wgConfig"
)

// Поля, которые проверяет link.Validate и меняет форма «Изменить». Строки совпадают с
// именами полей формы в интерфейсе.
const (
	FieldName           Field = "name"
	FieldProvider       Field = "provider"
	FieldPeer           Field = "peer"
	FieldTransport      Field = "transport"
	FieldThreads        Field = "threads"
	FieldStreamsPerCred Field = "streamsPerCred"
	FieldObfProfile     Field = "obfProfile"
	FieldObfKey         Field = "obfKey"
	FieldObfTiming      Field = "obfTimingMs"
	FieldDNSMode        Field = "dnsMode"
	FieldDNSServers     Field = "dnsServers"
	FieldMTU            Field = "mtu"
)

// Profile описывает один профиль подключения.
type Profile struct {
	ID, Name, Provider, Peer, Transport       string
	ObfProfile, ObfKey                        string
	ObfTimingMs, Threads, StreamsPerCred, MTU int
	ClientID, CallLink, DNSMode               string
	DNSServers                                []string
	GeneratedClientID                         bool
	WGConfig                                  string
}

// Missing возвращает поля, без которых профиль нельзя подключить.
// Ссылка на звонок нужна всем провайдерам, кроме direct.
func (p Profile) Missing() []Field {
	var missing []Field
	if p.Provider != "direct" && strings.TrimSpace(p.CallLink) == "" {
		missing = append(missing, FieldCallLink)
	}
	if strings.TrimSpace(p.WGConfig) == "" {
		missing = append(missing, FieldWGConfig)
	}
	return missing
}

// RuleKind задаёт вид правила обхода туннеля.
type RuleKind string

const (
	RuleIP     RuleKind = "ip"
	RuleSubnet RuleKind = "subnet"
	RuleDomain RuleKind = "domain"
)

// Rule исключает адрес, подсеть или домен из туннеля.
type Rule struct {
	Kind    RuleKind
	Value   string
	Comment string // до 80 символов, без управляющих
	// Off: правило хранится, но не действует. Нулевое значение в старых настройках это
	// «включено».
	Off bool
}

// AppRule - программа, которая во время сеанса выходит в сеть только через туннель.
type AppRule struct {
	Path    string // абсолютный путь к .exe
	Comment string
	// Off: программа хранится в списке, но не ограничивается.
	Off bool
}

// SplitMode задаёт, куда идут адреса из списка правил.
type SplitMode string

const (
	// SplitBypass: список идёт напрямую, остальное через туннель. Пустое значение тоже он.
	SplitBypass SplitMode = ""
	// SplitOnly: через туннель идёт только список, остальное напрямую.
	SplitOnly SplitMode = "only"
)

// Options задаёт параметры одного подключения, не относящиеся к профилю.
// Нулевые SplitOff и SplitMode дают прежнее поведение: список правил идёт мимо туннеля.
type Options struct {
	KillSwitch, AllowLAN bool
	Rules                []Rule
	// SplitOff выключает раздельное туннелирование: правила хранятся, но не действуют,
	// и весь трафик идёт через туннель.
	SplitOff  bool
	SplitMode SplitMode
	// Apps - программы только через туннель. Действуют и при выключенном раздельном
	// туннелировании: блок программ от правил не зависит.
	Apps []AppRule
}

// ActiveApps возвращает пути программ, которые ограничиваются в подключении.
func (o Options) ActiveApps() []string {
	var out []string
	for _, a := range o.Apps {
		if !a.Off {
			out = append(out, a.Path)
		}
	}
	return out
}

// AppsActive сообщает, что хотя бы одна программа ограничивается.
func (o Options) AppsActive() bool {
	return len(o.ActiveApps()) > 0
}

// ActiveRules возвращает правила, которые действуют в подключении.
func (o Options) ActiveRules() []Rule {
	if o.SplitOff {
		return nil
	}
	return o.Rules
}

// TunnelOnly сообщает, что через туннель идёт только список правил.
func (o Options) TunnelOnly() bool {
	return !o.SplitOff && o.SplitMode == SplitOnly
}

// Blocks сообщает, что подключение держит блокировку. Когда через туннель идёт только список,
// остальной трафик и должен идти напрямую, поэтому блокировки нет.
func (o Options) Blocks() bool {
	return o.KillSwitch && !o.TunnelOnly()
}

// ConnectRequest передаётся от окна службе при подключении.
type ConnectRequest struct {
	Profile Profile
	Options Options
}

// VKSession передаётся от окна службе после входа в VK: куки учётной записи и User-Agent
// окна входа. Обратно служба куки не отдаёт, в журнал они не пишутся.
type VKSession struct {
	Cookies, UserAgent string
}

// Physical описывает физический интерфейс, через который идёт трафик мимо туннеля.
type Physical struct {
	LUID               uint64
	Index4, Index6     uint32
	Gateway4, Gateway6 netip.Addr
	DNS                []netip.Addr
}
