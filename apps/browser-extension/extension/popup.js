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

const MESSAGES = {
  unavailable: "NoHack デスクトップアプリが起動していません。",
  not_allowed: "この拡張は NoHack デスクトップアプリに許可されていません。",
  locked: "Vault がロックされています。NoHack デスクトップアプリで解除してください。",
  no_vault: "Vault がまだありません。NoHack デスクトップアプリで作成してください。",
  unsupported_page: "このページには入力できません（https のページだけが対象です）。",
  not_found: "このページ用の項目が見つかりません。",
  bad_request: "要求を処理できませんでした。",
  denied: "デスクトップアプリで許可されなかったため、入力しませんでした。",
  navigated: "ページが切り替わったため、入力を中止しました。",
  no_field: "パスワードの入力欄が見つかりませんでした。",
  empty: "このサイトの項目はありません。完全に同じアドレスで登録した項目だけが表示されます。",
};

const originEl = document.getElementById("origin");
const messageEl = document.getElementById("message");
const itemsEl = document.getElementById("items");

function show(code) {
  messageEl.textContent = MESSAGES[code] ?? MESSAGES.bad_request;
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
  messageEl.textContent = "NoHack デスクトップアプリで「許可して入力」を押してください。";
  itemsEl.replaceChildren();
  let result;
  try {
    result = await chrome.runtime.sendMessage({ type: "fill", tabId, origin, id });
  } catch {
    return;
  }
  if (result === "filled") return window.close();
  if (result === "username_only") {
    messageEl.textContent = "ユーザー名を入力しました。次の画面でもう一度選んでください。";
    return;
  }
  show(result);
}

async function main() {
  const tab = await activeTab();
  const origin = originOf(tab);
  if (!origin || tab?.id === undefined) return show("unsupported_page");
  originEl.textContent = origin;

  const response = await native({ type: "query", origin });
  if (response.type !== "items") return show(response.code);
  if (response.items.length === 0) return show("empty");

  for (const item of response.items) {
    const button = document.createElement("button");
    const avatar = document.createElement("span");
    const text = document.createElement("span");
    const title = document.createElement("strong");
    const username = document.createElement("span");
    // 項目の内容は必ず文字として入れる（HTML として解釈させない）。
    // 頭文字の色は、デスクトップアプリと同じ決め方（題名から 6 色のどれか）。
    let hue = 0;
    for (const ch of item.title) hue = (Math.imul(hue, 31) + ch.codePointAt(0)) >>> 0;
    avatar.className = `avatar h${hue % 6}`;
    avatar.setAttribute("aria-hidden", "true");
    avatar.textContent = ([...item.title.trim()][0] ?? "?").toUpperCase();
    text.className = "text";
    title.textContent = item.title;
    username.textContent = item.username || "ユーザー名なし";
    text.append(title, username);
    button.append(avatar, text);
    button.addEventListener("click", () => fill(tab.id, origin, item.id));
    const li = document.createElement("li");
    li.append(button);
    itemsEl.append(li);
  }
  itemsEl.querySelector("button")?.focus();
}

main();
