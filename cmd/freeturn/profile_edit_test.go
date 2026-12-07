package main

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/vanbujhm/freeturn-windows/internal/link"
	"github.com/vanbujhm/freeturn-windows/internal/model"
)

// hexKey - ключ обфускации в виде, который примет ядро.
var hexKey = strings.Repeat("ab", 32)

// editOf копирует вид профиля в правку; ключ пуст, то есть «не менять».
func editOf(v ProfileView) ProfileEdit {
	return ProfileEdit{
		Name: v.Name, Peer: v.Peer, Transport: v.Transport, ObfProfile: v.ObfProfile,
		DNSMode: v.DNSMode, Threads: v.Threads, StreamsPerCred: v.StreamsPerCred,
		ObfTimingMs: v.ObfTimingMs, MTU: v.MTU, DNSServers: v.DNSServers,
	}
}

func fieldsOf(t *testing.T, err error) []model.Field {
	t.Helper()
	var ae *Error
	if !errors.As(err, &ae) {
		t.Fatalf("ожидалась *Error, получили %v", err)
	}
	return ae.Fields
}

func TestUpdateProfileChangesFields(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	ed := editOf(v)
	ed.Peer = "198.51.100.7:443"
	ed.Name = "Новый"
	ed.Transport = "udp"
	ed.Threads = 4
	ed.StreamsPerCred = 6
	ed.DNSMode = "doh"
	ed.DNSServers = []string{" 1.1.1.1 ", ""}
	ed.MTU = 1400
	if err := e.api.UpdateProfile(v.ID, ed); err != nil {
		t.Fatal(err)
	}
	got, _ := e.store.Get(v.ID)
	if got.Peer != "198.51.100.7:443" || got.Name != "Новый" || got.Transport != "udp" ||
		got.Threads != 4 || got.StreamsPerCred != 6 || got.DNSMode != "doh" || got.MTU != 1400 ||
		!slices.Equal(got.DNSServers, []string{"1.1.1.1"}) {
		t.Fatalf("профиль не изменён: %+v", got)
	}
	list, err := e.api.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	lv := list[0]
	if lv.Peer != got.Peer || lv.Transport != "udp" || lv.Threads != 4 || lv.StreamsPerCred != 6 ||
		lv.DNSMode != "doh" || lv.MTU != 1400 || !slices.Equal(lv.DNSServers, []string{"1.1.1.1"}) {
		t.Fatalf("вид не отдаёт новые значения: %+v", lv)
	}
}

func TestProfileViewDNSServersNotNil(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	if v.DNSServers == nil {
		t.Fatal("DNSServers = nil: интерфейс получит null вместо списка")
	}
}

func TestUpdateProfileEmptyNameUsesPeer(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, map[string]any{"name": "Старое"})
	ed := editOf(v)
	ed.Name = "  "
	if err := e.api.UpdateProfile(v.ID, ed); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.store.Get(v.ID); got.Name != got.Peer {
		t.Fatalf("имя %q, ожидался адрес сервера", got.Name)
	}
}

func TestUpdateProfileKeepsKey(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, map[string]any{"obf": "rtpopus", "key": hexKey})
	if !v.KeySet {
		t.Fatal("KeySet = false у профиля с ключом")
	}
	ed := editOf(v)
	ed.Peer = "198.51.100.7:443"
	if err := e.api.UpdateProfile(v.ID, ed); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.store.Get(v.ID); got.ObfKey != hexKey || got.Peer != "198.51.100.7:443" {
		t.Fatalf("ключ потерян или адрес не изменён: peer %q", got.Peer)
	}
}

func TestUpdateProfileObfRoundTrip(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, map[string]any{"obf": "rtpopus", "key": hexKey, "timing": 20})
	ed := editOf(v)
	ed.ObfProfile = "none"
	if err := e.api.UpdateProfile(v.ID, ed); err != nil {
		t.Fatalf("выключение обфускации: %v", err)
	}
	if got, _ := e.store.Get(v.ID); got.ObfKey != hexKey || got.ObfTimingMs != 20 || got.ObfProfile != "none" {
		t.Fatalf("ключ или тайминг потерян при none: obf %q timing %d", got.ObfProfile, got.ObfTimingMs)
	}
	ed.ObfProfile = "rtpopus"
	if err := e.api.UpdateProfile(v.ID, ed); err != nil {
		t.Fatalf("включение обратно без ключа: %v", err)
	}
}

func TestUpdateProfileNewKeyLowercased(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	ed := editOf(v)
	ed.ObfProfile = "rtpopus"
	ed.ObfKey = " " + strings.Repeat("AB", 32) + " "
	if err := e.api.UpdateProfile(v.ID, ed); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.store.Get(v.ID); got.ObfKey != hexKey {
		t.Fatal("новый ключ не приведён к нижнему регистру")
	}
}

func TestUpdateProfileRejectKeepsStore(t *testing.T) {
	cases := []struct {
		name   string
		change func(*ProfileEdit)
		field  model.Field
	}{
		{"адрес без порта", func(ed *ProfileEdit) { ed.Peer = "нет-порта" }, model.FieldPeer},
		{"обфускация без ключа", func(ed *ProfileEdit) { ed.ObfProfile = "rtpopus" }, model.FieldObfKey},
		{"MTU 9000", func(ed *ProfileEdit) { ed.MTU = 9000 }, model.FieldMTU},
		{"режим DNS", func(ed *ProfileEdit) { ed.DNSMode = "custom" }, model.FieldDNSMode},
	}
	for _, c := range cases {
		e := newEnv(t)
		v := e.importProfile(t, nil)
		before, _ := e.store.Get(v.ID)
		ed := editOf(v)
		ed.Name = "Другое"
		c.change(&ed)
		err := e.api.UpdateProfile(v.ID, ed)
		if apiCode(t, err) != codeBadField {
			t.Fatalf("%s: код %v", c.name, err)
		}
		if f := fieldsOf(t, err); !slices.Equal(f, []model.Field{c.field}) {
			t.Fatalf("%s: поля %v", c.name, f)
		}
		if after, _ := e.store.Get(v.ID); !reflect.DeepEqual(before, after) {
			t.Fatalf("%s: отклонённая правка изменила профиль", c.name)
		}
	}
}

func TestUpdateProfileErrorHidesKey(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	ed := editOf(v)
	ed.ObfProfile = "rtpopus"
	ed.ObfKey = strings.Repeat("zz", 32)
	err := e.api.UpdateProfile(v.ID, ed)
	if apiCode(t, err) != codeBadField {
		t.Fatalf("ключ не в hex принят: %v", err)
	}
	if strings.Contains(err.Error(), "zz") {
		t.Fatalf("текст ошибки цитирует ключ: %v", err)
	}
}

func TestUpdateProfileMTUChecksConfig(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, map[string]any{"mtu": 1300})
	zeroMTU := strings.Replace(testWGConfig, "Address", "MTU = 0\nAddress", 1)
	if err := e.api.SetWGConfig(v.ID, zeroMTU); err != nil {
		t.Fatal(err)
	}
	v, _ = viewByID(t, e, v.ID)
	ed := editOf(v)
	ed.MTU = 0
	err := e.api.UpdateProfile(v.ID, ed)
	if apiCode(t, err) != codeBadField || !slices.Equal(fieldsOf(t, err), []model.Field{model.FieldMTU}) {
		t.Fatalf("MTU 0 при конфиге без MTU принят: %v", err)
	}
}

func TestUpdateProfileRejectsUnknownProvider(t *testing.T) {
	e := newEnv(t)
	v := e.importProfile(t, nil)
	p, _ := e.store.Get(v.ID)
	p.Provider = "old"
	if _, err := e.store.Save(p); err != nil {
		t.Fatal(err)
	}
	err := e.api.UpdateProfile(v.ID, editOf(v))
	if apiCode(t, err) != codeBadField || !strings.Contains(err.Error(), "импортируйте профиль заново") {
		t.Fatalf("неизвестный провайдер: %v", err)
	}
}

func TestUpdateProfileNotFound(t *testing.T) {
	e := newEnv(t)
	if apiCode(t, e.api.UpdateProfile("нет", ProfileEdit{})) != codeNoProfile {
		t.Fatal("правка несуществующего профиля")
	}
}

func TestPreviewRejectsBadField(t *testing.T) {
	e := newEnv(t)
	_, err := e.api.PreviewLink(encodeLink(t, map[string]any{"dns": "custom"}))
	if apiCode(t, err) != codeBadLink || err.Error() != link.ErrDNSMode.Error() {
		t.Fatalf("ссылка с недопустимым режимом DNS: %v", err)
	}
}

// viewByID находит профиль в ListProfiles.
func viewByID(t *testing.T, e *testEnv, id string) (ProfileView, bool) {
	t.Helper()
	list, err := e.api.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range list {
		if v.ID == id {
			return v, true
		}
	}
	return ProfileView{}, false
}
