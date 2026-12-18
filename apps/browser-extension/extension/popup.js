// NoHack のブラウザ拡張（ポップアップ）。
//
// この拡張は薄い層で、常駐するスクリプトもサイトへの常時アクセス権も持たない。
// 利用者がツールバーのアイコンを押したとき、そのタブにだけ一時的に触れる（activeTab）。
//
// - ページのオリジンは、ページの申告ではなくブラウザが報告するタブの URL から取る。
// - どの項目を出すか、認証情報を返すかはデスクトップアプリが決める。
// - このポップアップはパスワードを受け取らない。項目を選ぶと、入力は background.js が行う。
"use strict";

const HOST = "com.moontechnica.nohack";

// 画面の文言は _locales/<言語>/messages.json にある（ブラウザの表示言語で選ばれる。既定は英語）。
const t = (key, substitutions) => chrome.i18n.getMessage(key, substitutions) || key;

// 文書の言語は、選ばれた文言の言語に合わせる（フォントの選び方が変わる）。
document.documentElement.lang = chrome.i18n.getUILanguage().toLowerCase().startsWith("ja") ? "ja" : "en";
for (const el of document.querySelectorAll("[data-i18n]")) el.textContent = t(el.dataset.i18n);

// 状態ごとの見せ方: 印（icon と色）と、retry（「もう一度試す」を出すか）。
// 見出しと次にすることは、messages.json の state_<状態>_title / state_<状態>_body。
const STATES = {
  unavailable: { icon: "app", tone: "warn", retry: true },
  not_allowed: { icon: "alert", tone: "bad" },
  locked: { icon: "lock", tone: "", retry: true },
  no_vault: { icon: "app", tone: "", retry: true },
  unsupported_page: { icon: "globe", tone: "" },
  not_found: { icon: "alert", tone: "warn", retry: true },
  bad_request: { icon: "alert", tone: "warn", retry: true },
  denied: { icon: "x", tone: "", retry: true },
  navigated: { icon: "alert", tone: "warn", retry: true },
  no_field: { icon: "alert", tone: "warn", retry: true },
  empty: { icon: "key", tone: "" },
  waiting: { icon: "spinner", tone: "" },
  username_only: { icon: "check", tone: "ok" },
};

// 線画のアイコン（24 × 24）。中身は固定の文字列だけ。
const ICONS = {
  app: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
  alert: '<path d="M12 4 2.8 19.5h18.4z"/><path d="M12 10v4.5M12 17.2v.3"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.6 2.8 2.6 15.2 0 18M12 3c-2.6 2.8-2.6 15.2 0 18"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8.5-8.5M16 7l2.5 2.5M13.5 9.5 15 11"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  enter: '<path d="M19 5v7a3 3 0 0 1-3 3H6"/><path d="m10 11-4 4 4 4"/>',
};

function icon(name) {
  const span = document.createElement("span");
  span.className = "ic";
  span.setAttribute("aria-hidden", "true");
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  for (const [k, v] of Object.entries({ fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round" })) {
    svg.setAttribute(k, v);
  }
  svg.innerHTML = ICONS[name]; // 上の固定の文字列だけ。
  span.append(svg);
  return span;
}

const $ = (id) => document.getElementById(id);
const itemsEl = $("items");

/** 一覧を隠して、状態（見出しと次にすること）を出す。 */
function show(code) {
  if (!Object.hasOwn(STATES, code)) code = "bad_request";
  const state = STATES[code];
  $("loading").hidden = true;
  $("list").hidden = true;
  itemsEl.replaceChildren();
  const mark = $("state-icon");
  mark.className = `state-icon ${state.tone}`;
  if (state.icon === "spinner") {
    const spinner = document.createElement("div");
    spinner.className = "spinner";
    mark.replaceChildren(spinner);
    mark.className = "state-icon plain";
  } else {
    mark.replaceChildren(icon(state.icon));
  }
  $("state-title").textContent = t(`state_${code}_title`);
  $("state-body").textContent = t(`state_${code}_body`);
  $("retry").hidden = !state.retry;
  $("state").hidden = false;
}

async function native(request) {
  try {
    return await chrome.runtime.sendNativeMessage(HOST, request);
  } catch {
    return { type: "error", code: "unavailable" };
  }
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

function originOf(tab) {
  try {
    const url = new URL(tab?.url ?? "");
    return url.origin === "null" ? null : url.origin;
  } catch {
    return null;
  }
}

async function fill(tabId, origin, id) {
  // 入力はバックグラウンドに任せる。確認のためにデスクトップアプリへ切り替えると
  // このポップアップは閉じるが、処理は続く。
  show("waiting");
  let result;
  try {
    result = await chrome.runtime.sendMessage({ type: "fill", tabId, origin, id });
  } catch {
    return;
  }
  if (result === "filled") return window.close();
  show(result);
}

/** 上の帯に、いま開いているサイトを出す。https でなければ、鍵の印を警告にする。 */
function showSite(origin) {
  const url = new URL(origin);
  const secure = url.protocol === "https:";
  $("origin").textContent = secure ? url.host : origin;
  $("site").title = origin;
  $("site").classList.toggle("plain", !secure);
  $("site-icon").replaceWith(Object.assign(icon(secure ? "lock" : "alert"), { id: "site-icon" }));
  $("site").hidden = false;
}

async function main() {
  $("state").hidden = true;
  $("list").hidden = true;
  $("loading").hidden = false;
  const tab = await activeTab();
  const origin = originOf(tab);
  if (!origin || tab?.id === undefined) return show("unsupported_page");
  showSite(origin);

  const response = await native({ type: "query", origin });
  if (response.type !== "items") return show(response.code);
  if (response.items.length === 0) return show("empty");

  itemsEl.replaceChildren();
  for (const item of response.items) {
    const button = document.createElement("button");
    const avatar = document.createElement("span");
    const text = document.createElement("span");
    const title = document.createElement("strong");
    const username = document.createElement("span");
    const go = document.createElement("span");
    // 項目の内容は必ず文字として入れる（HTML として解釈させない）。
    // 頭文字の色は、デスクトップアプリと同じ決め方（題名から 6 色のどれか）。
    let hue = 0;
    for (const ch of item.title) hue = (Math.imul(hue, 31) + ch.codePointAt(0)) >>> 0;
    avatar.className = `avatar h${hue % 6}`;
    avatar.setAttribute("aria-hidden", "true");
    // サービスのロゴ → サイトのアイコン → 頭文字、の順に使う。値は形を確かめてから使う。
    const mark = markFor(item);
    if (mark) {
      avatar.className = "avatar logo";
      avatar.append(mark);
    } else {
      avatar.textContent = ([...item.title.trim()][0] ?? "?").toUpperCase();
    }
    text.className = "text";
    title.textContent = item.title;
    username.textContent = item.username || t("no_username");
    text.append(title, username);
    go.className = "go";
    go.setAttribute("aria-hidden", "true");
    go.append(t("fill"), icon("enter"));
    button.type = "button";
    button.setAttribute("aria-label", t("fill_item_label", [item.title, item.username || t("no_username")]));
    button.append(avatar, text, go);
    button.addEventListener("click", () => fill(tab.id, origin, item.id));
    const li = document.createElement("li");
    li.append(button);
    itemsEl.append(li);
  }
  $("count").textContent = String(response.items.length);
  $("loading").hidden = true;
  $("list").hidden = false;
  itemsEl.querySelector("button")?.focus();
}

// 上下の矢印で項目を選ぶ。
itemsEl.addEventListener("keydown", (event) => {
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  const buttons = [...itemsEl.querySelectorAll("button")];
  const at = buttons.indexOf(document.activeElement);
  const next = buttons[(at + (event.key === "ArrowDown" ? 1 : buttons.length - 1)) % buttons.length];
  next?.focus();
  event.preventDefault();
});
$("retry").addEventListener("click", main);

main();

const SVG_NS = "http://www.w3.org/2000/svg";
const COLOR = /^#[0-9A-Fa-f]{6}$/;
const PATH = /^[0-9A-Za-z .,\-]+$/;
const PNG = /^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/;

/** 項目の印（ロゴの SVG か、アイコンの画像）。使えなければ null。 */
function markFor(item) {
  const brand = item.brand;
  if (brand && COLOR.test(brand.fg) && COLOR.test(brand.bg) && PATH.test(brand.path)) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 32 32");
    const box = document.createElementNS(SVG_NS, "rect");
    box.setAttribute("width", "32");
    box.setAttribute("height", "32");
    box.setAttribute("rx", "9");
    box.setAttribute("fill", brand.bg);
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("transform", "translate(7 7) scale(0.75)");
    path.setAttribute("fill", brand.fg);
    path.setAttribute("d", brand.path);
    svg.append(box, path);
    return svg;
  }
  if (typeof item.icon === "string" && item.icon.length < 64 * 1024 && PNG.test(item.icon)) {
    const img = document.createElement("img");
    img.alt = "";
    img.src = item.icon;
    return img;
  }
  return null;
}
