// Настройки: переключатели. Каждое нажатие сразу сохраняется.
import { API, fail, loadSettings, loadStatus } from "../api";
import { h } from "../dom";
import { type SettingsFlag, splitView, withFlag } from "../state";
import { type Screen, state, subscribe } from "../store";
import * as S from "../strings";

type Flag = SettingsFlag;

interface Toggle {
  flag: Flag;
  title: string;
  hint: string;
}

const TOGGLES: Toggle[] = [
  { flag: "KillSwitch", title: S.settings.killSwitch, hint: S.settings.killSwitchHint },
  { flag: "AllowLAN", title: S.settings.allowLAN, hint: S.settings.allowLANHint },
  { flag: "Autostart", title: S.settings.autostart, hint: S.settings.autostartHint },
  { flag: "ConnectOnLaunch", title: S.settings.connectOnLaunch, hint: S.settings.connectOnLaunchHint },
];

export function createSettings(): Screen {
  const resetBanner = h("div", { class: "banner warn", hidden: true, text: S.settings.resetBanner });
  const notice = h("p", { class: "muted small-text", hidden: true, text: S.settings.appliesNext });
  const inputs = new Map<Flag, HTMLInputElement>();
  // Когда через туннель идёт только список, защита от утечек не действует.
  const killSwitchOff = h("span", { class: "small-text warn-text", text: S.settings.killSwitchOff, hidden: true });

  const rows = TOGGLES.map((t) => {
    const input = h("input", { type: "checkbox", class: "switch-input", id: `set-${t.flag}` });
    input.addEventListener("change", () => void change(t.flag, input));
    inputs.set(t.flag, input);
    return h(
      "label",
      { class: "card row between toggle", for: `set-${t.flag}` },
      h(
        "div",
        { class: "stack tight" },
        h("strong", { text: t.title }),
        h("span", { class: "muted small-text", text: t.hint }),
        t.flag === "KillSwitch" && killSwitchOff,
      ),
      h("span", { class: "switch" }, input, h("span", { class: "track" })),
    );
  });

  const vkState = h("span", { class: "muted small-text" });
  const vkLogin = h("button", { class: "btn secondary", type: "button", text: S.settings.vkLogin });
  const vkLogout = h("button", { class: "btn secondary", type: "button", text: S.settings.vkLogout });
  vkLogin.addEventListener("click", () => void vkCall(() => API.VKLogin()));
  vkLogout.addEventListener("click", () => void vkCall(() => API.VKLogout()));
  const vkRow = h(
    "div",
    { class: "card row between", id: "vk-account" },
    h("div", { class: "stack tight" }, h("strong", { text: S.settings.vkAccount }), vkState),
    vkLogin,
    vkLogout,
  );

  const el = h(
    "section",
    { class: "screen" },
    h("h2", { class: "screen-title", text: S.settings.title }),
    resetBanner,
    ...rows,
    vkRow,
    notice,
  );

  // Пока одна запись идёт, переключатели недоступны: второе нажатие не может собрать
  // настройки из устаревших значений и вернуть первое.
  let busy = false;
  let vkBusy = false;

  async function change(flag: Flag, input: HTMLInputElement): Promise<void> {
    // Значение читается до render(): render выставляет переключатели из старых настроек
    // и затёр бы нажатие.
    const value = input.checked;
    const cur = state.settings;
    if (!cur || busy) {
      render();
      return;
    }
    busy = true;
    render();
    const next = withFlag(cur, flag, value);
    try {
      try {
        await API.SaveSettings(next);
        state.settingsReset = false;
      } catch (e) {
        fail(e);
      }
      // Что записалось на самом деле, показывает ответ службы, а не нажатие.
      await loadSettings().catch(() => {});
    } finally {
      busy = false;
      render();
    }
  }

  async function vkCall(call: () => Promise<void>): Promise<void> {
    vkBusy = true;
    render();
    try {
      await call();
    } catch (e) {
      fail(e);
    }
    try {
      await loadStatus();
    } catch {
      // Состояние обновит следующее событие.
    }
    vkBusy = false;
    render();
  }

  function render(): void {
    const s = state.settings;
    if (s) {
      inputs.get("KillSwitch")!.checked = s.Options.KillSwitch;
      inputs.get("AllowLAN")!.checked = s.Options.AllowLAN;
      inputs.get("Autostart")!.checked = s.Autostart;
      inputs.get("ConnectOnLaunch")!.checked = s.ConnectOnLaunch;
    }
    const split = splitView(s?.Options);
    killSwitchOff.hidden = !(s?.Options.KillSwitch && split.on && split.mode === "only");
    for (const input of inputs.values()) input.disabled = !s || busy;
    resetBanner.hidden = !state.settingsReset;
    const live = ["connecting", "vk_login", "connected", "reconnecting"].includes(state.status.Phase);
    notice.hidden = !live;
    const signedIn = !!state.status.VKSession;
    vkState.textContent = signedIn ? S.settings.vkSignedIn : S.settings.vkSignedOut;
    vkLogin.hidden = signedIn;
    vkLogout.hidden = !signedIn;
    const phase = state.status.Phase;
    vkLogin.disabled = vkBusy || state.vkLogin;
    vkLogout.disabled = vkBusy || (phase !== "idle" && phase !== "error");
  }

  subscribe("settings", render);
  subscribe("banners", render);
  subscribe("status", render);
  render();
  return { el, onShow: render };
}
