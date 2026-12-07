// Форма «Изменить»: имя, сервер и сетевые параметры профиля одной правкой. Проверяет значения
// окно (UpdateProfile), отвергнутое поле подсвечивается. Ключ обфускации только вводится:
// текущий интерфейс не получает.
import type { ProfileView } from "../../bindings/github.com/vanbujhm/freeturn-windows/cmd/freeturn/index.js";
import { API, fail, loadProfiles } from "../api";
import { h, toast } from "../dom";
import { toApiError } from "../state";
import { state } from "../store";
import * as S from "../strings";

export interface ProfileForm {
  el: HTMLElement;
  // refresh показывает или прячет подсказку о подключении. Введённые значения не трогает.
  refresh(): void;
}

// isConnectedTo: к профилю идёт или уже идёт подключение, правка подействует после переподключения.
export function isConnectedTo(id: string): boolean {
  const phase = state.status.Phase;
  return state.status.ProfileID === id && phase !== "" && phase !== "idle" && phase !== "error";
}

type Control = HTMLInputElement | HTMLSelectElement;

export function createProfileForm(p: ProfileView): ProfileForm {
  const F = S.profiles.form;
  const controls: Control[] = [];

  const text = (name: string, value: string, placeholder = "", extra: Record<string, string> = {}) =>
    track(
      h("input", {
        class: "input",
        type: "text",
        name,
        value,
        placeholder,
        autocomplete: "off",
        spellcheck: "false",
        ...extra,
      }),
    );
  const numbers: HTMLInputElement[] = [];
  // В числовом поле ноль - «по умолчанию», поэтому показывается пустым.
  const num = (name: string, value: number, placeholder: string) =>
    trackNumber(
      h("input", {
        class: "input",
        type: "number",
        name,
        min: "0",
        step: "1",
        value: value > 0 ? String(value) : "",
        placeholder,
      }),
    );
  const select = (name: string, value: string, options: [string, string][]) => {
    const el = track(h("select", { class: "input", name }));
    el.append(...options.map(([v, label]) => h("option", { value: v, text: label })));
    el.value = options.some(([v]) => v === value) ? value : options[0][0];
    return el;
  };
  function track<T extends Control>(el: T): T {
    controls.push(el);
    return el;
  }
  function trackNumber(el: HTMLInputElement): HTMLInputElement {
    numbers.push(el);
    return track(el);
  }

  const name = text("name", p.Name);
  const peer = text("peer", p.Peer, F.peerPlaceholder);
  const transport = select("transport", p.Transport, [
    ["", F.default],
    ["tcp", "tcp"],
    ["udp", "udp"],
  ]);
  const threads = num("threads", p.Threads, F.default);
  const spc = p.Provider === "vk" ? num("streamsPerCred", p.StreamsPerCred, F.default) : null;
  const obfProfile = select("obfProfile", p.ObfProfile || "none", [
    ["none", "none"],
    ["rtpopus", "rtpopus"],
    ["rtpopus2", "rtpopus2"],
    ["rtpopus3", "rtpopus3"],
  ]);
  const obfTiming = num("obfTimingMs", p.ObfTimingMs, F.default);
  const obfKey = text("obfKey", "", p.KeySet ? F.keySet : F.keyEmpty, { type: "password" });
  const dnsMode = select("dnsMode", p.DNSMode, [
    ["", F.default],
    ["auto", "auto"],
    ["plain", "plain"],
    ["doh", "doh"],
  ]);
  const dnsServers = text("dnsServers", (p.DNSServers ?? []).join(", "), F.dnsServersPlaceholder);
  const mtu = num("mtu", p.MTU, F.fromConfig);

  const hint = h("div", { class: "callout", text: F.connectedHint });
  const errorText = h("p", { class: "bad-text", role: "alert", hidden: true });
  const saveBtn = h("button", { class: "btn secondary", type: "button", text: S.profiles.save });

  const labeled = (label: string, control: Control) => h("label", { class: "field" }, h("span", { class: "label", text: label }), control);

  const el = h(
    "div",
    { class: "stack" },
    h("span", { class: "label", text: F.title }),
    hint,
    labeled(F.name, name),
    labeled(F.peer, peer),
    h("div", { class: "row" }, labeled(F.transport, transport), labeled(F.threads, threads), spc ? labeled(F.streamsPerCred, spc) : null),
    h("div", { class: "row" }, labeled(F.obfProfile, obfProfile), labeled(F.obfTimingMs, obfTiming)),
    labeled(F.obfKey, obfKey),
    h("div", { class: "row" }, labeled(F.dnsMode, dnsMode), labeled(F.dnsServers, dnsServers)),
    labeled(F.mtu, mtu),
    errorText,
    h("div", { class: "row end" }, saveBtn),
  );

  const toInt = (c: HTMLInputElement) => {
    const n = Number.parseInt(c.value, 10);
    return Number.isFinite(n) ? n : 0;
  };

  // notInteger: поле с дробью, экспонентой или недописанным числом. Такое значение не
  // округляется и не становится «по умолчанию» молча. Отрицательное проверит окно.
  const notInteger = (c: HTMLInputElement) => c.validity.badInput || (c.value.trim() !== "" && !/^-?\d+$/.test(c.value.trim()));

  function markInvalid(c: Control | undefined, message: string): void {
    c?.classList.add("invalid");
    c?.setAttribute("aria-invalid", "true");
    errorText.textContent = message;
    errorText.hidden = false;
    c?.focus();
  }

  function clearError(): void {
    for (const c of controls) {
      c.classList.remove("invalid");
      c.removeAttribute("aria-invalid");
    }
    errorText.hidden = true;
    errorText.textContent = "";
  }

  let busy = false;
  async function save(): Promise<void> {
    if (busy) return;
    clearError();
    const wrong = numbers.find(notInteger);
    if (wrong) {
      markInvalid(wrong, S.profiles.form.notInteger);
      return;
    }
    busy = true;
    saveBtn.disabled = true;
    try {
      await API.UpdateProfile(p.ID, {
        Name: name.value,
        Peer: peer.value,
        Transport: transport.value,
        Threads: toInt(threads),
        StreamsPerCred: spc ? toInt(spc) : p.StreamsPerCred,
        ObfProfile: obfProfile.value,
        ObfTimingMs: toInt(obfTiming),
        ObfKey: obfKey.value,
        DNSMode: dnsMode.value,
        DNSServers: dnsServers.value
          .split(",")
          .map((s) => s.trim())
          .filter((s) => s !== ""),
        MTU: toInt(mtu),
      });
      obfKey.value = "";
      toast(S.profiles.saved);
      await loadProfiles();
    } catch (e) {
      const info = toApiError(e);
      if (info.code === "bad_field") {
        markInvalid(
          controls.find((c) => c.name === info.fields[0]),
          info.message || S.apiErrors.bad_field,
        );
      } else {
        fail(e);
      }
    } finally {
      busy = false;
      saveBtn.disabled = false;
    }
  }
  saveBtn.addEventListener("click", () => void save());

  function refresh(): void {
    hint.hidden = !isConnectedTo(p.ID);
  }
  refresh();
  return { el, refresh };
}
