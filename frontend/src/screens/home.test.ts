// @vitest-environment jsdom
// Главный экран, пока открыто окно входа в VK: заголовок входа и кнопка, которая ждёт.
import { beforeEach, describe, expect, test, vi } from "vitest";

vi.mock("@wailsio/runtime", () => ({ Browser: { OpenURL: vi.fn() } }));
vi.mock("../api", () => ({
  API: { VKLogin: vi.fn(async () => {}) },
  errorText: () => "",
  fail: vi.fn(),
}));

import * as S from "../strings";
import { notify, state } from "../store";
import { createHome } from "./home";

function mount(): HTMLElement {
  document.body.replaceChildren();
  const { el } = createHome(() => {});
  document.body.append(el);
  notify("status");
  return el;
}

const power = (el: HTMLElement) => el.querySelector<HTMLButtonElement>("button.power")!;
const title = (el: HTMLElement) => el.querySelector(".state-title")!.textContent;

beforeEach(() => {
  state.vkLogin = false;
  state.profiles = [{ ID: "p1", Name: "Тест" }] as never;
  state.selectedId = "p1";
  state.status = { Phase: "idle" };
});

describe("главный экран во время входа в VK", () => {
  test("без окна входа в idle кнопка подключает", () => {
    const el = mount();
    expect(title(el)).toBe(S.phases.idle.title);
    expect(power(el).disabled).toBe(false);
  });

  test.each([
    ["idle", { Phase: "idle" }],
    ["error", { Phase: "error", Code: "vk_login_cancelled" }],
  ])("в фазе %s показывает вход, а кнопка ждёт", (_name, status) => {
    state.status = status;
    state.vkLogin = true;
    const el = mount();
    expect(title(el)).toBe(S.phases.vk_login.title);
    expect(el.querySelector(".state-detail")!.textContent).toBe(S.phases.vk_login.detail);
    expect(power(el).disabled).toBe(true);
  });

  test("service_down остаётся как есть: кнопка и так ждёт, заголовок про службу", () => {
    state.status = { Phase: "error", Code: "service_down" };
    state.vkLogin = true;
    const el = mount();
    expect(title(el)).toBe(S.serviceDownTitle);
    expect(power(el).disabled).toBe(true);
  });

  test("в подключённом состоянии окно входа ничего не меняет", () => {
    state.status = { Phase: "connected" };
    state.vkLogin = true;
    const el = mount();
    expect(title(el)).toBe(S.phases.connected.title);
    expect(power(el).disabled).toBe(false);
  });
});
