package link

import (
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/vanbujhm/freeturn-windows/internal/model"
)

// ErrField - общая метка ошибок Validate: errors.Is(err, ErrField) отличает недопустимое поле
// от повреждённой ссылки.
var ErrField = errors.New("недопустимое значение в профиле")

// Причины отказа Validate. Тексты постоянные и не цитируют значение: ключ обфускации - секрет.
var (
	ErrProvider   = errors.New("провайдер должен быть vk или direct")
	ErrPeer       = errors.New("адрес сервера должен быть вида хост:порт")
	ErrTransport  = errors.New("транспорт должен быть tcp или udp")
	ErrNegative   = errors.New("число не может быть отрицательным")
	ErrObfProfile = errors.New("обфускация должна быть none, rtpopus, rtpopus2 или rtpopus3")
	ErrObfKey     = errors.New("для обфускации нужен ключ из 64 шестнадцатеричных символов")
	ErrDNSMode    = errors.New("режим DNS должен быть auto, plain или doh")
	ErrDNSServer  = errors.New("DNS-сервер должен быть вида хост или хост:порт")
	ErrMTU        = errors.New("MTU должен быть от 1280 до 1500")
)

// Пределы MTU туннеля. Ядро их не задаёт, но меньше 1280 не работает IPv6, а больше 1500 не
// пройдёт обычная сеть.
const (
	MinMTU = 1280
	MaxMTU = 1500
)

// obfKeyLen - длина ключа обфускации в байтах; одна для rtpopus, rtpopus2 и rtpopus3.
const obfKeyLen = 32

// FieldError - недопустимое значение одного поля профиля.
type FieldError struct {
	Field model.Field
	Err   error
}

func (e *FieldError) Error() string   { return e.Err.Error() }
func (e *FieldError) Unwrap() []error { return []error{ErrField, e.Err} }

func fieldErr(f model.Field, err error) *FieldError { return &FieldError{Field: f, Err: err} }

// Validate проверяет профиль по правилам ядра (internal/config ядра): отказ получает то, что
// ядро отвергло бы при подключении. Сверх ядра проверяются формат адресов (сервер и
// DNS-серверы) и MTU: ядро узнало бы о них слишком поздно. Пустые строки и нули значат
// «по умолчанию ядра». Возвращает первую найденную ошибку.
func Validate(p model.Profile) error {
	switch p.Provider {
	case "vk", "direct":
	default:
		return fieldErr(model.FieldProvider, ErrProvider)
	}
	if !validHostPort(p.Peer) {
		return fieldErr(model.FieldPeer, ErrPeer)
	}
	switch p.Transport {
	case "", "tcp", "udp":
	default:
		return fieldErr(model.FieldTransport, ErrTransport)
	}
	if p.Threads < 0 {
		return fieldErr(model.FieldThreads, ErrNegative)
	}
	// Ядро читает потоки на учётку только у vk.
	if p.Provider == "vk" && p.StreamsPerCred < 0 {
		return fieldErr(model.FieldStreamsPerCred, ErrNegative)
	}
	switch p.ObfProfile {
	case "", "none":
	case "rtpopus", "rtpopus2", "rtpopus3":
		if key, err := hex.DecodeString(p.ObfKey); err != nil || len(key) != obfKeyLen {
			return fieldErr(model.FieldObfKey, ErrObfKey)
		}
	default:
		return fieldErr(model.FieldObfProfile, ErrObfProfile)
	}
	// Тайминг при none не ошибка: ядро его тогда просто не применяет.
	if p.ObfTimingMs < 0 {
		return fieldErr(model.FieldObfTiming, ErrNegative)
	}
	switch p.DNSMode {
	case "", "auto", "plain", "doh":
	default:
		return fieldErr(model.FieldDNSMode, ErrDNSMode)
	}
	for _, s := range p.DNSServers {
		if !validDNSServer(s) {
			return fieldErr(model.FieldDNSServers, ErrDNSServer)
		}
	}
	if p.MTU != 0 && (p.MTU < MinMTU || p.MTU > MaxMTU) {
		return fieldErr(model.FieldMTU, ErrMTU)
	}
	return nil
}

// validHostPort: «хост:порт», порт 1–65535. IPv6 в квадратных скобках.
func validHostPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return false
	}
	return validHost(host)
}

// validDNSServer: хост или «хост:порт». Без порта ядро подставляет 53.
func validDNSServer(s string) bool {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return validHostPort(s)
	}
	return validHost(s)
}

// validHost: IP без зоны или имя из ASCII-букв, цифр, точек, дефисов и подчёркиваний без
// пустых меток; одна точка в конце допустима. Это то, что принимает системный резолвер, через
// который ядро ищет адрес. Имена не на латинице принимаются в punycode.
func validHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" {
			return false
		}
		for _, r := range label {
			ok := r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
			if !ok {
				return false
			}
		}
	}
	return true
}
