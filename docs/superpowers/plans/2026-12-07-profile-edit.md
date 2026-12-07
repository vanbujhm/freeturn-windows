# Правка параметров профиля: план реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** В блоке «Изменить» карточки профиля одна форма меняет имя, сервер и сетевые параметры,
значения проверяет та же функция, что и импорт по ссылке.

**Architecture:** `link.Validate(model.Profile)` проверяет профиль по правилам ядра и
возвращает `*link.FieldError`; `Parse` вызывает её после сборки профиля. Окно получает метод
`UpdateProfile(id, ProfileEdit)` поверх существующего `updateProfile` и несекретные поля в
`ProfileView`. Интерфейс - новый модуль формы, встроенный в `profiles.ts`.

**Tech Stack:** Go 1.x (стандартная библиотека: `net`, `net/netip`, `encoding/hex`), Wails 3
привязки, TypeScript без фреймворка (`h()` из `dom.ts`), vitest + jsdom.

**Spec:** `docs/superpowers/specs/2026-12-07-profile-edit-design.md`

## Global Constraints

- Работа в ветке `feat/profile-edit` (worktree `.claude/worktrees/profile-edit`), от `main`.
- Комментарии и сообщения коммитов на русском в стиле репозитория; каждый коммит кончается строкой
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Никогда не добавлять в коммит `internal/logo/assets/` и `internal/netcfg/physical.go`.
- Не запускать `freeturn.exe` и окна для проверок: всё, что требует окна, - ручная проверка
  пользователя.
- Проверки не строже ядра (решение пользователя); сверх ядра только формат адреса
  (`Peer`, DNS-серверы) и MTU 1280–1500; отрицательные числа - ошибка.
- Ни ключ обфускации, ни ссылка на звонок, ни конфиг WireGuard не попадают в `ProfileView`,
  текст ошибки или журнал. Тест `TestViewsHaveNoSecrets` ищет в JSON подстроку `ObfKey`, поэтому
  признак «ключ задан» называется `KeySet`.
- Тексты ошибок проверки никогда не цитируют значение поля.

## Review Focus

1. Профиль с включённой обфускацией и уже сохранённым ключом: правка с пустым полем ключа не
   стирает ключ и проходит проверку (тест `TestUpdateProfileKeepsKey`, Task 2).
2. Выключение обфускации (`none`) и обратное включение без ввода ключа: ключ и тайминг
   переживают оба шага (тест `TestUpdateProfileObfRoundTrip`, Task 2).
3. Отклонённая правка не меняет файл профилей ни в одном поле (тест
   `TestUpdateProfileRejectKeepsStore`, Task 2).
4. IPv6-адрес сервера `[2001:db8::1]:56000` и DNS-сервер `2606:4700::1111` без порта принимаются
   (случаи в `TestValidate`, Task 1).
5. Пока профиль подключён, статус обновляется каждую секунду: введённые в форму значения не
   пропадают от обновления статуса (тест «статус не сбрасывает ввод», Task 3).

---

### Task 1: Проверка профиля в `internal/link`

**Files:**
- Modify: `internal/model/profile.go` (константы полей рядом с `FieldCallLink`)
- Create: `internal/link/validate.go`
- Create: `internal/link/validate_test.go`
- Modify: `internal/link/link.go` (`Parse` вызывает `Validate`)
- Modify: `internal/link/link_test.go` (значения, которые ядро не примет)

**Interfaces:**
- Produces (model): `FieldName "name"`, `FieldPeer "peer"`, `FieldProvider "provider"`,
  `FieldTransport "transport"`, `FieldThreads "threads"`, `FieldStreamsPerCred "streamsPerCred"`,
  `FieldObfProfile "obfProfile"`, `FieldObfKey "obfKey"`, `FieldObfTiming "obfTimingMs"`,
  `FieldDNSMode "dnsMode"`, `FieldDNSServers "dnsServers"`, `FieldMTU "mtu"` - все `model.Field`.
- Produces (link):
  - `func Validate(p model.Profile) error` - первая найденная ошибка или nil;
  - `type FieldError struct { Field model.Field; Err error }` с `Error() string` = `Err.Error()`
    и `Unwrap() []error` = `{ErrField, Err}`;
  - `var ErrField = errors.New("недопустимое значение в профиле")`;
  - причины: `ErrProvider`, `ErrPeer`, `ErrTransport`, `ErrNegative`, `ErrObfProfile`,
    `ErrObfKey`, `ErrDNSMode`, `ErrDNSServer`, `ErrMTU` (тексты ниже);
  - `const MinMTU = 1280`, `MaxMTU = 1500`.

Тексты причин (точные):

| Ошибка | Текст |
| --- | --- |
| `ErrProvider` | `провайдер должен быть vk или direct` |
| `ErrPeer` | `адрес сервера должен быть вида хост:порт` |
| `ErrTransport` | `транспорт должен быть tcp или udp` |
| `ErrNegative` | `число не может быть отрицательным` |
| `ErrObfProfile` | `обфускация должна быть none, rtpopus, rtpopus2 или rtpopus3` |
| `ErrObfKey` | `для обфускации нужен ключ из 64 шестнадцатеричных символов` |
| `ErrDNSMode` | `режим DNS должен быть auto, plain или doh` |
| `ErrDNSServer` | `DNS-сервер должен быть вида хост или хост:порт` |
| `ErrMTU` | `MTU должен быть от 1280 до 1500` |

Правила (раздел 4 спеки): `Provider` ∈ {vk, direct}; `Peer` через `net.SplitHostPort`, порт
`strconv.Atoi` 1–65535, хост - `netip.ParseAddr` без зоны или имя: только ASCII-буквы, цифры,
`.`, `-`, ни одной пустой метки; `Transport` ∈ {"", tcp, udp}; `Threads`, `StreamsPerCred`,
`ObfTimingMs`, `MTU` < 0 → `ErrNegative`; `StreamsPerCred` проверяется только у `vk`;
`ObfProfile` ∈ {"", none, rtpopus, rtpopus2, rtpopus3}; если профиль не "" и не none -
`hex.DecodeString(ObfKey)` даёт ровно 32 байта; тайминг при `none` не ошибка; `DNSMode` ∈ {"",
auto, plain, doh}; каждый DNS-сервер: если `net.SplitHostPort` удался - хост и порт по правилу
`Peer`, иначе вся строка - хост; `MTU` 0 или 1280–1500. `Name` не проверяется.

- [ ] **Step 1: Написать `TestValidate` (таблица) в `internal/link/validate_test.go`**

Хелпер `good()` возвращает профиль `{Provider: "vk", Peer: "203.0.113.5:56000"}`; каждый случай
меняет одно поле. Принимаются: `good()`; `Peer` `vpn.example.com:443`, `[2001:db8::1]:56000`;
`Provider` direct; `Transport` udp; `Threads` 500; `ObfProfile` rtpopus3 с
`ObfKey = strings.Repeat("ab", 32)`; `ObfKey` в верхнем регистре; `ObfProfile` none с
`ObfTimingMs` 20 и пустым ключом; `DNSServers` `{"1.1.1.1", "8.8.8.8:53", "2606:4700::1111",
"dns.example"}`; `MTU` 0, 1280, 1500; `direct` со `StreamsPerCred` -1 (не проверяется).
Отвергаются (поле, причина):

```go
{"peer без порта", func(p *model.Profile) { p.Peer = "203.0.113.5" }, model.FieldPeer, ErrPeer},
{"порт 0", func(p *model.Profile) { p.Peer = "203.0.113.5:0" }, model.FieldPeer, ErrPeer},
{"порт 70000", func(p *model.Profile) { p.Peer = "h:70000" }, model.FieldPeer, ErrPeer},
{"пробел в хосте", func(p *model.Profile) { p.Peer = "a b:1" }, model.FieldPeer, ErrPeer},
{"пустая метка", func(p *model.Profile) { p.Peer = "a..b:1" }, model.FieldPeer, ErrPeer},
{"провайдер", func(p *model.Profile) { p.Provider = "ok" }, model.FieldProvider, ErrProvider},
{"транспорт", func(p *model.Profile) { p.Transport = "quic" }, model.FieldTransport, ErrTransport},
{"потоки", func(p *model.Profile) { p.Threads = -1 }, model.FieldThreads, ErrNegative},
{"spc у vk", func(p *model.Profile) { p.StreamsPerCred = -1 }, model.FieldStreamsPerCred, ErrNegative},
{"обфускация", func(p *model.Profile) { p.ObfProfile = "quic" }, model.FieldObfProfile, ErrObfProfile},
{"нет ключа", func(p *model.Profile) { p.ObfProfile = "rtpopus" }, model.FieldObfKey, ErrObfKey},
{"ключ base64", func(p *model.Profile) { p.ObfProfile = "rtpopus"; p.ObfKey = "ZmFrZS1rZXk" }, model.FieldObfKey, ErrObfKey},
{"ключ 31 байт", func(p *model.Profile) { p.ObfProfile = "rtpopus"; p.ObfKey = strings.Repeat("ab", 31) }, model.FieldObfKey, ErrObfKey},
{"тайминг", func(p *model.Profile) { p.ObfTimingMs = -5 }, model.FieldObfTiming, ErrNegative},
{"режим DNS", func(p *model.Profile) { p.DNSMode = "custom" }, model.FieldDNSMode, ErrDNSMode},
{"DNS-сервер", func(p *model.Profile) { p.DNSServers = []string{"1.1.1.1", "a b"} }, model.FieldDNSServers, ErrDNSServer},
{"MTU мал", func(p *model.Profile) { p.MTU = 1279 }, model.FieldMTU, ErrMTU},
{"MTU велик", func(p *model.Profile) { p.MTU = 1501 }, model.FieldMTU, ErrMTU},
```

Для отвергнутых: `errors.As(err, &fe)`, `fe.Field == want`, `errors.Is(err, reason)`,
`errors.Is(err, ErrField)`.

- [ ] **Step 2: Написать `TestValidateErrorHidesKey`**

Ключ `strings.Repeat("zz", 32)` (не hex) с `rtpopus`: `err.Error()` не содержит `"zz"`.

- [ ] **Step 3: Запустить, убедиться, что не собирается**

Run: `go test ./internal/link/`
Expected: FAIL, `undefined: Validate`.

- [ ] **Step 4: Добавить константы полей в `internal/model/profile.go` и реализовать
  `internal/link/validate.go`** по интерфейсу и правилам выше.

- [ ] **Step 5: Запустить тесты Validate**

Run: `go test ./internal/link/ -run 'TestValidate' -v`
Expected: PASS.

- [ ] **Step 6: `Parse` вызывает `Validate` и тест импорта**

В `Parse` после подстановки имени и `ObfProfile = "none"`: `if err := Validate(p); err != nil
{ return model.Profile{}, err }`. Новый тест `TestParseRejectsBadField`:
`Parse(encode(base(map[string]any{"dns": "custom"})))` → `errors.Is(err, ErrField)` и
`errors.Is(err, ErrDNSMode)`. В `TestParseFull` заменить значения, которые ядро не примет:
`"obf": "rtpopus2"`, `"key": strings.Repeat("ab", 32)`, `"dns": "doh"`; соответствующие
ожидания в проверке поправить. Прочие тесты, падающие из-за новых правил, править так же -
значениями, которые примет ядро; проверяемое ими поведение не менять.

- [ ] **Step 7: Запустить пакет и модель**

Run: `go test ./internal/link/ ./internal/model/`
Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add internal/model/profile.go internal/link/validate.go internal/link/validate_test.go internal/link/link.go internal/link/link_test.go
git commit -m "feat: проверка полей профиля по правилам ядра при импорте ссылки"
```

---

### Task 2: `UpdateProfile` и несекретные поля в `ProfileView`

**Files:**
- Modify: `cmd/freeturn/api.go` (`ProfileView`, `viewOf`, `linkError`, новый тип и метод, код
  ошибки `codeBadField = "bad_field"`)
- Modify: `cmd/freeturn/api_test.go`

**Interfaces:**
- Consumes: `link.Validate`, `link.FieldError`, `link.ErrField`, константы `model.Field*` из
  Task 1; `wgconf.ParseForTunnel(text string, mtu int)`; `a.updateProfile(id, func(*model.Profile)
  *Error) error`.
- Produces:
  - `ProfileView` получает поля `Transport, ObfProfile, DNSMode string`;
    `Threads, StreamsPerCred, ObfTimingMs, MTU int`; `DNSServers []string` (nil → `[]string{}`);
    `KeySet bool` (ключ непуст).
  - `type ProfileEdit struct { Name, Peer, Transport, ObfProfile, ObfKey, DNSMode string;
    Threads, StreamsPerCred, ObfTimingMs, MTU int; DNSServers []string }`
  - `func (a *API) UpdateProfile(id string, e ProfileEdit) error`
  - ошибка `bad_field`: `*Error{Code: "bad_field", Message: <текст причины>, Fields: []model.Field{<поле>}}`.

Порядок внутри `UpdateProfile` (в замыкании `updateProfile`): обрезать пробелы у строк и у
каждого DNS-сервера, пустые серверы выкинуть; `Name` пусто → `Peer`; ключ: непустой
`strings.ToLower` заменяет `p.ObfKey`, пустой оставляет прежний; скопировать поля; `ObfProfile`
пусто → `none`; `link.Validate(p)`, `*link.FieldError` → `bad_field` с `fe.Field` и `fe.Err.Error()`
(для `provider`, который форма не меняет, текст `провайдер профиля не поддерживается, импортируйте
профиль заново`);
если `p.WGConfig != ""` и MTU изменился - `wgconf.ParseForTunnel(p.WGConfig, p.MTU)`, ошибка →
`bad_field` по `mtu` с текстом `в конфиге WireGuard нет MTU, задайте его здесь`. `linkError`:
`errors.Is(err, link.ErrField)` → `codeBadLink` с текстом причины (через `errors.As` на
`*link.FieldError`, `fe.Err.Error()`).

- [ ] **Step 1: Написать тесты в `cmd/freeturn/api_test.go`**

Хелпер `editOf(v ProfileView) ProfileEdit` копирует поля вида в правку (ключ пуст).
- `TestUpdateProfileChangesFields`: импорт, правка `Peer = "198.51.100.7:443"`, `Name = "Новый"`,
  `Transport = "udp"`, `Threads = 4`, `StreamsPerCred = 6`, `DNSMode = "doh"`,
  `DNSServers = []string{" 1.1.1.1 ", ""}`, `MTU = 1400` → `store.Get` содержит все значения,
  `DNSServers == []string{"1.1.1.1"}`; `ListProfiles()[0]` отдаёт их же.
- `TestUpdateProfileEmptyNameUsesPeer`: `Name = "  "` → имя равно `Peer`.
- `TestUpdateProfileKeepsKey`: импорт с `"obf": "rtpopus", "key": strings.Repeat("ab", 32)`
  (в `encodeLink` ключ по умолчанию `testObfKey` - передать свой); правка с пустым `ObfKey`
  и `Peer` другим → nil, ключ в хранилище прежний; `KeySet == true`.
- `TestUpdateProfileObfRoundTrip`: из прошлого состояния с `ObfTimingMs = 20` правка
  `ObfProfile = "none"` → nil, ключ и тайминг в хранилище; затем `ObfProfile = "rtpopus"` с
  пустым ключом → nil.
- `TestUpdateProfileNewKeyLowercased`: `ObfKey = strings.Repeat("AB", 32)` с `rtpopus` → в
  хранилище `strings.Repeat("ab", 32)`.
- `TestUpdateProfileRejectKeepsStore`: таблица `{Peer: "нет-порта"} → peer`,
  `{ObfProfile: "rtpopus"} без ключа у профиля без ключа → obfKey`, `{MTU: 9000} → mtu`,
  `{DNSMode: "custom"} → dnsMode`: `apiCode == codeBadField`, `ae.Fields == []model.Field{want}`,
  `store.Get` равен профилю до правки (`reflect.DeepEqual`).
- `TestUpdateProfileErrorHidesKey`: ключ `strings.Repeat("zz", 32)` с `rtpopus` → текст ошибки
  без `"zz"`.
- `TestUpdateProfileMTUChecksConfig`: импорт с `"mtu": 1300`, `SetWGConfig` конфигом с `MTU = 0`
  (как в `TestSetWGConfigUsesProfileMTU`), правка `MTU = 0` → `bad_field` по `mtu`.
- `TestUpdateProfileNotFound`: `UpdateProfile("нет", ProfileEdit{})` → `codeNoProfile`.
- `TestPreviewRejectsBadField`: `PreviewLink(encodeLink(t, map[string]any{"dns": "custom"}))` →
  `codeBadLink`, `Message` = текст `link.ErrDNSMode`.
- `TestViewsHaveNoSecrets` не меняется и должен проходить с новыми полями (если импорт в нём
  начнёт падать из-за ключа не в hex - ключ используется только при obf, по умолчанию `none`).

- [ ] **Step 2: Запустить, убедиться, что не собирается**

Run: `go test ./cmd/freeturn/`
Expected: FAIL, `undefined: ProfileEdit`.

- [ ] **Step 3: Реализовать изменения `api.go` по интерфейсу выше.**

- [ ] **Step 4: Запустить пакет**

Run: `go test ./cmd/freeturn/`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add cmd/freeturn/api.go cmd/freeturn/api_test.go
git commit -m "feat: метод UpdateProfile меняет параметры сохранённого профиля"
```

---

### Task 3: Форма «Изменить» в интерфейсе

**Files:**
- Create: `frontend/src/screens/profile-form.ts`
- Create: `frontend/src/screens/profile-form.test.ts`
- Modify: `frontend/src/screens/profiles.ts` (встроить форму первой в `<details class="edit">`,
  подписка на статус для подсказки)
- Modify: `frontend/src/strings.ts` (`profiles.form`, `fields`, `apiErrors.bad_field`)

**Interfaces:**
- Consumes: `API.UpdateProfile(id, edit)` и поля `ProfileView` из Task 2 (привязки:
  `cd frontend; npm ci; npm run bindings` в worktree, если `frontend/bindings` нет);
  `toApiError`, `fail`, `toast`, `h`, `state`, `loadProfiles`.
- Produces:
  - `export function createProfileForm(p: ProfileView): { el: HTMLElement; refresh(): void }` -
    `refresh()` показывает или прячет подсказку о подключении по `state.status`, ввод не трогает.
  - `export function isConnectedTo(id: string): boolean` - `state.status.ProfileID === id` и фаза
    не `""`, `idle`, `error`.

Поведение (раздел 6 спеки):
- Поля и идентификаторы для тестов: `name`, `peer`, `transport` (select: `""` «по умолчанию»,
  `tcp`, `udp`), `threads`, `streamsPerCred` (только `p.Provider === "vk"`), `obfProfile`
  (select: `none`, `rtpopus`, `rtpopus2`, `rtpopus3`), `obfTimingMs`, `obfKey` (type `password`,
  autocomplete off, placeholder `S.profiles.form.keySet` или `keyEmpty` по `KeySet`),
  `dnsMode` (select: `""`, `auto`, `plain`, `doh`), `dnsServers` (текст через запятую), `mtu`.
  Каждое поле - элемент с `name` равным строке `model.Field`, чтобы ошибку можно было найти
  по `fields[0]`.
- Числа: пустое поле → 0; в поле 0 показывается пустым с placeholder «по умолчанию» (`mtu`:
  «из конфига»).
- «Сохранить» → `API.UpdateProfile(p.ID, {…})`, DNS-серверы `split(",")`. Успех: поле ключа
  очищается, `toast(S.profiles.saved)`, `loadProfiles()`. Ошибка `bad_field`: у элемента
  `[name=<fields[0]>]` класс `invalid` и `aria-invalid="true"`, текст `message` в `p.error-text`
  под формой; прочие ошибки - `fail(e)`. Повторное сохранение снимает прежнюю подсветку.
- Подсказка `S.profiles.form.connectedHint` = «Профиль подключён: изменения вступят в силу после
  переподключения» - `div.callout`, `hidden` = `!isConnectedTo(p.ID)`.
- В `profiles.ts`: формы карточек хранятся в массиве, пересоздаваемом в `renderList`;
  `subscribe("status", () => forms.forEach((f) => f.refresh()))`. Список по статусу не
  перестраивается.
- Строки: `profiles.form` (подписи полей, `default: "по умолчанию"`, `fromConfig: "из конфига"`,
  `keySet: "Ключ задан, оставьте пустым, чтобы не менять"`, `keyEmpty: "64 шестнадцатеричных
  символа"`, `dnsServersPlaceholder: "1.1.1.1, 8.8.8.8"`, `title: "Параметры"`, `connectedHint`);
  `fields` дополняются подписями новых полей; `apiErrors.bad_field = "Значение не подошло"` и
  `bad_field` в `apiErrorsReasonOnly`.

- [ ] **Step 1: Написать `frontend/src/screens/profile-form.test.ts`** (jsdom, мок `../api` как
  в `rules.test.ts`, `UpdateProfile` - `vi.fn`)

Фикстура `view`: `{ID: "p1", Name: "Дом", Peer: "203.0.113.5:56000", Provider: "vk",
Transport: "udp", Threads: 0, StreamsPerCred: 6, ObfProfile: "rtpopus", ObfTimingMs: 20,
DNSMode: "doh", DNSServers: ["1.1.1.1", "8.8.8.8"], MTU: 0, KeySet: true, Missing: [],
ClientID: "", GeneratedClientID: false}`.
- «форма заполнена из профиля»: `[name=peer]` = `203.0.113.5:56000`, `[name=transport]` = `udp`,
  `[name=threads]` = `""`, `[name=dnsServers]` = `1.1.1.1, 8.8.8.8`, `[name=mtu]` = `""`,
  `[name=obfKey]` = `""` и placeholder `S.profiles.form.keySet`.
- «у direct нет потоков на учётку»: `Provider: "direct"` → `[name=streamsPerCred]` нет.
- «сохранение отправляет правку»: поменять `peer` на `198.51.100.7:443`, `threads` на `4`,
  `dnsServers` на `9.9.9.9, 1.0.0.1` и нажать «Сохранить» → `UpdateProfile` вызван с
  `("p1", expect.objectContaining({Peer: "198.51.100.7:443", Threads: 4, MTU: 0, ObfKey: "",
  DNSServers: ["9.9.9.9", "1.0.0.1"]}))`.
- «bad_field подсвечивает поле»: `UpdateProfile` отклоняется `{cause: {code: "bad_field",
  message: "адрес сервера должен быть вида хост:порт", fields: ["peer"]}}` →
  `[name=peer]` имеет класс `invalid`, в форме виден текст причины.
- «подсказка о подключении»: `state.status = {Phase: "connected", ProfileID: "p1"}`,
  `refresh()` → подсказка видна; `{Phase: "idle", ProfileID: "p1"}`, `refresh()` → скрыта.
- «статус не сбрасывает ввод»: ввести `peer`, `refresh()` со сменой статуса → значение `peer` на месте.

- [ ] **Step 2: Запустить, убедиться, что падает**

Run: `cd frontend; npx vitest run src/screens/profile-form.test.ts`
Expected: FAIL, модуль `./profile-form` не найден.

- [ ] **Step 3: Реализовать `profile-form.ts`, строки и встроить форму в `profiles.ts`.**

Существующие редакторы ссылки на звонок и конфига остаются под формой как есть.

- [ ] **Step 4: Запустить тесты и проверку типов**

Run: `cd frontend; npm test; npm run typecheck`
Expected: все тесты PASS, `tsc` без ошибок.

- [ ] **Step 5: Commit**

```bash
git add frontend/src/screens/profile-form.ts frontend/src/screens/profile-form.test.ts frontend/src/screens/profiles.ts frontend/src/strings.ts
git commit -m "feat: форма правки параметров профиля"
```

---

### Task 4: Итоговая проверка

- [ ] **Step 1: Go**

Run: `go vet ./... && go test ./...`
Expected: всё PASS.

- [ ] **Step 2: Фронтенд**

Run: `cd frontend; npm test; npm run typecheck; npm run build`
Expected: PASS, сборка без ошибок.

- [ ] **Step 3: Список ручной проверки для пользователя** (окно не запускать):
  - открыть «Изменить» у профиля, сменить сервер, сохранить, переподключиться - идёт новый адрес;
  - при подключённом профиле видна подсказка, после «Отключить» она пропадает;
  - ввести `abc` в «Сервер» - поле подсвечено, текст причины виден, профиль не изменился;
  - выключить и включить обфускацию, не вводя ключ - подключение работает.
