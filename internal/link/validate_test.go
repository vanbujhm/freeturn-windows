package link

import (
	"errors"
	"strings"
	"testing"

	"github.com/vanbujhm/freeturn-windows/internal/model"
)

func good() model.Profile {
	return model.Profile{Provider: "vk", Peer: "203.0.113.5:56000"}
}

func TestValidateAccepts(t *testing.T) {
	key := strings.Repeat("ab", 32)
	cases := []struct {
		name   string
		change func(*model.Profile)
	}{
		{"минимальный профиль", func(p *model.Profile) {}},
		{"имя хоста", func(p *model.Profile) { p.Peer = "vpn.example.com:443" }},
		{"IPv6", func(p *model.Profile) { p.Peer = "[2001:db8::1]:56000" }},
		// Системный резолвер принимает подчёркивание и точку в конце: такие ссылки подключаются.
		{"подчёркивание в имени", func(p *model.Profile) { p.Peer = "srv_1.example.com:443" }},
		{"точка в конце имени", func(p *model.Profile) { p.Peer = "vpn.example.com.:443" }},
		{"DNS-сервер с точкой в конце", func(p *model.Profile) { p.DNSServers = []string{"dns.example."} }},
		{"direct", func(p *model.Profile) { p.Provider = "direct" }},
		{"udp", func(p *model.Profile) { p.Transport = "udp" }},
		{"tcp", func(p *model.Profile) { p.Transport = "tcp" }},
		{"много потоков", func(p *model.Profile) { p.Threads = 500 }},
		{"rtpopus3 с ключом", func(p *model.Profile) { p.ObfProfile = "rtpopus3"; p.ObfKey = key }},
		{"ключ в верхнем регистре", func(p *model.Profile) { p.ObfProfile = "rtpopus"; p.ObfKey = strings.ToUpper(key) }},
		{"тайминг при none без ключа", func(p *model.Profile) { p.ObfProfile = "none"; p.ObfTimingMs = 20 }},
		{"режим DNS", func(p *model.Profile) { p.DNSMode = "plain" }},
		{"DNS-серверы", func(p *model.Profile) {
			p.DNSServers = []string{"1.1.1.1", "8.8.8.8:53", "2606:4700::1111", "dns.example"}
		}},
		{"MTU по умолчанию", func(p *model.Profile) { p.MTU = 0 }},
		{"MTU 1280", func(p *model.Profile) { p.MTU = 1280 }},
		{"MTU 1500", func(p *model.Profile) { p.MTU = 1500 }},
		{"spc у direct не проверяется", func(p *model.Profile) { p.Provider = "direct"; p.StreamsPerCred = -1 }},
	}
	for _, c := range cases {
		p := good()
		c.change(&p)
		if err := Validate(p); err != nil {
			t.Errorf("%s: отвергнут: %v", c.name, err)
		}
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name   string
		change func(*model.Profile)
		field  model.Field
		reason error
	}{
		{"peer без порта", func(p *model.Profile) { p.Peer = "203.0.113.5" }, model.FieldPeer, ErrPeer},
		{"пустой peer", func(p *model.Profile) { p.Peer = "" }, model.FieldPeer, ErrPeer},
		{"порт 0", func(p *model.Profile) { p.Peer = "203.0.113.5:0" }, model.FieldPeer, ErrPeer},
		{"порт 70000", func(p *model.Profile) { p.Peer = "h:70000" }, model.FieldPeer, ErrPeer},
		{"порт не число", func(p *model.Profile) { p.Peer = "h:abc" }, model.FieldPeer, ErrPeer},
		{"пробел в хосте", func(p *model.Profile) { p.Peer = "a b:1" }, model.FieldPeer, ErrPeer},
		{"пустая метка", func(p *model.Profile) { p.Peer = "a..b:1" }, model.FieldPeer, ErrPeer},
		{"пустой хост", func(p *model.Profile) { p.Peer = ":56000" }, model.FieldPeer, ErrPeer},
		{"провайдер", func(p *model.Profile) { p.Provider = "ok" }, model.FieldProvider, ErrProvider},
		{"пустой провайдер", func(p *model.Profile) { p.Provider = "" }, model.FieldProvider, ErrProvider},
		{"транспорт", func(p *model.Profile) { p.Transport = "quic" }, model.FieldTransport, ErrTransport},
		{"потоки", func(p *model.Profile) { p.Threads = -1 }, model.FieldThreads, ErrNegative},
		{"spc у vk", func(p *model.Profile) { p.StreamsPerCred = -1 }, model.FieldStreamsPerCred, ErrNegative},
		{"обфускация", func(p *model.Profile) { p.ObfProfile = "quic" }, model.FieldObfProfile, ErrObfProfile},
		{"нет ключа", func(p *model.Profile) { p.ObfProfile = "rtpopus" }, model.FieldObfKey, ErrObfKey},
		{"ключ base64", func(p *model.Profile) { p.ObfProfile = "rtpopus"; p.ObfKey = "ZmFrZS1rZXk" }, model.FieldObfKey, ErrObfKey},
		{"ключ 31 байт", func(p *model.Profile) {
			p.ObfProfile = "rtpopus"
			p.ObfKey = strings.Repeat("ab", 31)
		}, model.FieldObfKey, ErrObfKey},
		{"тайминг", func(p *model.Profile) { p.ObfTimingMs = -5 }, model.FieldObfTiming, ErrNegative},
		{"режим DNS", func(p *model.Profile) { p.DNSMode = "custom" }, model.FieldDNSMode, ErrDNSMode},
		{"DNS-сервер", func(p *model.Profile) { p.DNSServers = []string{"1.1.1.1", "a b"} }, model.FieldDNSServers, ErrDNSServer},
		{"DNS-сервер с плохим портом", func(p *model.Profile) { p.DNSServers = []string{"1.1.1.1:0"} }, model.FieldDNSServers, ErrDNSServer},
		{"MTU мал", func(p *model.Profile) { p.MTU = 1279 }, model.FieldMTU, ErrMTU},
		{"MTU велик", func(p *model.Profile) { p.MTU = 1501 }, model.FieldMTU, ErrMTU},
		{"MTU отрицателен", func(p *model.Profile) { p.MTU = -1 }, model.FieldMTU, ErrMTU},
	}
	for _, c := range cases {
		p := good()
		c.change(&p)
		err := Validate(p)
		var fe *FieldError
		if !errors.As(err, &fe) {
			t.Errorf("%s: ожидалась *FieldError, получили %v", c.name, err)
			continue
		}
		if fe.Field != c.field {
			t.Errorf("%s: поле %q, ожидалось %q", c.name, fe.Field, c.field)
		}
		if !errors.Is(err, c.reason) || !errors.Is(err, ErrField) {
			t.Errorf("%s: причина %v", c.name, err)
		}
	}
}

func TestValidateErrorHidesKey(t *testing.T) {
	p := good()
	p.ObfProfile = "rtpopus"
	p.ObfKey = strings.Repeat("zz", 32)
	err := Validate(p)
	if err == nil {
		t.Fatal("ключ не в hex принят")
	}
	if strings.Contains(err.Error(), "zz") {
		t.Fatalf("текст ошибки цитирует ключ: %v", err)
	}
}
