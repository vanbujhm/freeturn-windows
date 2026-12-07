// @vitest-environment jsdom
// Форма «Изменить»: заполняется из профиля, отправляет правку, подсвечивает отвергнутое поле,
// подсказывает про подключённый профиль и не теряет ввод при обновлении статуса.
import { beforeEach, describe, expect, test, vi } from "vitest";

const updateProfile = vi.hoisted(() => vi.fn());
const loadProfiles = vi.hoisted(() => vi.fn(async () => {}));
const fail = vi.hoisted(() => vi.fn());

vi.mock("../api", () => ({
  API: { UpdateProfile: (id: string, e: unknown) => updateProfile(id, e) },
  fail: (e: unknown) => fail(e),
  loadProfiles: () => loadProfiles(),
}));

import type { ProfileView } from "../../bindings/github.com/vanbujhm/freeturn-windows/cmd/freeturn/index.js";
import { state } from "../store";
import * as S from "../strings";
import { createProfileForm } from "./profile-form";

const view = (extra: Partial<ProfileView> = {}): ProfileView =>
  ({
    ID: "p1",
    Name: "Дом",
    Peer: "203.0.113.5:56000",
    Provider: "vk",
    ClientID: "",
    GeneratedClientID: false,
    Missing: [],
    Transport: "udp",
    Threads: 0,
    StreamsPerCred: 6,
    ObfProfile: "rtpopus",
    ObfTimingMs: 20,
    DNSMode: "doh",
    DNSServers: ["1.1.1.1", "8.8.8.8"],
    MTU: 0,
    KeySet: true,
    ...extra,
  }) as ProfileView;

function mount(v = view()) {
  document.body.replaceChildren();
  const form = createProfileForm(v);
  document.body.append(form.el);
  return form;
}

const field = <T extends HTMLElement = HTMLInputElement>(el: HTMLElement, name: string) =>
  el.querySelector<T>(`[name="${name}"]`);

function setValue(el: HTMLElement, name: string, value: string): void {
  const input = field<HTMLInputElement | HTMLSelectElement>(el, name)!;
  input.value = value;
  input.dispatchEvent(new Event("input"));
}

function save(el: HTMLElement): void {
  const btn = [...el.querySelectorAll("button")].find((b) => b.textContent === S.profiles.save)!;
  btn.click();
}

beforeEach(() => {
  updateProfile.mockReset();
  updateProfile.mockResolvedValue(undefined);
  loadProfiles.mockClear();
  fail.mockClear();
  state.status = { Phase: "idle" };
});

describe("форма правки профиля", () => {
  test("форма заполнена из профиля", () => {
    const { el } = mount();
    expect(field(el, "name")!.value).toBe("Дом");
    expect(field(el, "peer")!.value).toBe("203.0.113.5:56000");
    expect(field<HTMLSelectElement>(el, "transport")!.value).toBe("udp");
    expect(field(el, "threads")!.value).toBe("");
    expect(field(el, "streamsPerCred")!.value).toBe("6");
    expect(field<HTMLSelectElement>(el, "obfProfile")!.value).toBe("rtpopus");
    expect(field(el, "obfTimingMs")!.value).toBe("20");
    expect(field<HTMLSelectElement>(el, "dnsMode")!.value).toBe("doh");
    expect(field(el, "dnsServers")!.value).toBe("1.1.1.1, 8.8.8.8");
    expect(field(el, "mtu")!.value).toBe("");
    expect(field(el, "obfKey")!.value).toBe("");
    expect(field(el, "obfKey")!.placeholder).toBe(S.profiles.form.keySet);
    expect(field(el, "obfKey")!.type).toBe("password");
  });

  test("без ключа подсказка про формат ключа", () => {
    const { el } = mount(view({ KeySet: false }));
    expect(field(el, "obfKey")!.placeholder).toBe(S.profiles.form.keyEmpty);
  });

  test("у direct нет потоков на учётку", () => {
    const { el } = mount(view({ Provider: "direct" }));
    expect(field(el, "streamsPerCred")).toBeNull();
  });

  test("сохранение отправляет правку", async () => {
    const { el } = mount();
    setValue(el, "peer", "198.51.100.7:443");
    setValue(el, "threads", "4");
    setValue(el, "dnsServers", "9.9.9.9, 1.0.0.1");
    save(el);
    await vi.waitFor(() => expect(updateProfile).toHaveBeenCalledTimes(1));
    expect(updateProfile).toHaveBeenCalledWith(
      "p1",
      expect.objectContaining({
        Name: "Дом",
        Peer: "198.51.100.7:443",
        Transport: "udp",
        Threads: 4,
        StreamsPerCred: 6,
        ObfProfile: "rtpopus",
        ObfTimingMs: 20,
        ObfKey: "",
        DNSMode: "doh",
        DNSServers: ["9.9.9.9", "1.0.0.1"],
        MTU: 0,
      }),
    );
    await vi.waitFor(() => expect(loadProfiles).toHaveBeenCalled());
  });

  test("после сохранения поле ключа очищается", async () => {
    const { el } = mount();
    setValue(el, "obfKey", "ab".repeat(32));
    save(el);
    await vi.waitFor(() => expect(updateProfile).toHaveBeenCalledTimes(1));
    expect(updateProfile.mock.calls[0][1]).toMatchObject({ ObfKey: "ab".repeat(32) });
    await vi.waitFor(() => expect(field(el, "obfKey")!.value).toBe(""));
  });

  test("bad_field подсвечивает поле и показывает причину", async () => {
    const reason = "адрес сервера должен быть вида хост:порт";
    updateProfile.mockRejectedValue({ cause: { code: "bad_field", message: reason, fields: ["peer"] } });
    const { el } = mount();
    setValue(el, "peer", "abc");
    save(el);
    await vi.waitFor(() => expect(field(el, "peer")!.classList.contains("invalid")).toBe(true));
    expect(field(el, "peer")!.getAttribute("aria-invalid")).toBe("true");
    expect(el.textContent).toContain(reason);
    expect(fail).not.toHaveBeenCalled();
    expect(loadProfiles).not.toHaveBeenCalled();
  });

  test("повторное сохранение снимает подсветку", async () => {
    updateProfile.mockRejectedValueOnce({ cause: { code: "bad_field", message: "плохо", fields: ["peer"] } });
    const { el } = mount();
    save(el);
    await vi.waitFor(() => expect(field(el, "peer")!.classList.contains("invalid")).toBe(true));
    save(el);
    await vi.waitFor(() => expect(updateProfile).toHaveBeenCalledTimes(2));
    await vi.waitFor(() => expect(field(el, "peer")!.classList.contains("invalid")).toBe(false));
    expect(el.textContent).not.toContain("плохо");
  });

  test("нецелое число не уходит в правку и подсвечено", async () => {
    const { el } = mount();
    setValue(el, "threads", "1.5");
    save(el);
    await vi.waitFor(() => expect(field(el, "threads")!.classList.contains("invalid")).toBe(true));
    expect(updateProfile).not.toHaveBeenCalled();
    expect(el.textContent).toContain(S.profiles.form.notInteger);
  });

  test("прочие ошибки уходят в fail", async () => {
    const err = { cause: { code: "storage", message: "диск", fields: [] } };
    updateProfile.mockRejectedValue(err);
    const { el } = mount();
    save(el);
    await vi.waitFor(() => expect(fail).toHaveBeenCalledWith(err));
  });

  test("подсказка о подключении", () => {
    const form = mount();
    const hint = () => [...form.el.querySelectorAll<HTMLElement>(".callout")].find((n) => n.textContent === S.profiles.form.connectedHint)!;
    expect(hint().hidden).toBe(true);
    state.status = { Phase: "connected", ProfileID: "p1" };
    form.refresh();
    expect(hint().hidden).toBe(false);
    state.status = { Phase: "connected", ProfileID: "other" };
    form.refresh();
    expect(hint().hidden).toBe(true);
    state.status = { Phase: "idle", ProfileID: "p1" };
    form.refresh();
    expect(hint().hidden).toBe(true);
  });

  test("статус не сбрасывает ввод", () => {
    const form = mount();
    setValue(form.el, "peer", "198.51.100.7:443");
    state.status = { Phase: "connected", ProfileID: "p1" };
    form.refresh();
    expect(field(form.el, "peer")!.value).toBe("198.51.100.7:443");
  });
});
