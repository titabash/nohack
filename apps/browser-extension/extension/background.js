// NoHack のブラウザ拡張（バックグラウンド）。
//
// ポップアップで項目が選ばれたときの入力だけを受け持つ。デスクトップアプリが利用者に
// 確認を出している間、ポップアップは閉じてしまうことがあるので、ここで応答を待つ。
//
// - 受け付けるのは、この拡張自身のポップアップからの依頼だけ。Web ページからは呼べない。
// - パスワードを受け取るのは、デスクトップアプリで利用者が許可したときの 1 件だけ。
//   ページへ渡したら手放す。保存も記録もしない。
"use strict";

const HOST = "com.moontechnica.nohack";

function originOf(tab) {
  try {
    const url = new URL(tab?.url ?? "");
    return url.origin === "null" ? null : url.origin;
  } catch {
    return null;
  }
}

// ページの中で実行される。この関数だけがページに触れる。
// 最上位のフレームで、オリジンが想定どおりのときに限って入力する。
function fillPage(expectedOrigin, username, password) {
  if (window.top !== window || location.origin !== expectedOrigin) return "navigated";

  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.visibility !== "hidden" && !el.disabled && !el.readOnly;
  };
  const set = (el, value) => {
    // フレームワークが値の変更を検知できるよう、標準のセッターとイベントを使う。
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const passwordField = [...document.querySelectorAll('input[type="password"]')].find(visible);
  const candidates = [...(passwordField?.form ?? document).querySelectorAll("input")].filter(
    (el) => ["text", "email", "tel", ""].includes(el.getAttribute("type") ?? "") && visible(el),
  );
  // パスワード欄より前にある最後の入力欄をユーザー名欄とみなす。パスワード欄がなければ最初の欄。
  const usernameField = passwordField
    ? candidates.filter((el) => el.compareDocumentPosition(passwordField) & Node.DOCUMENT_POSITION_FOLLOWING).pop()
    : candidates.find((el) => /user|email|login|id/i.test(`${el.autocomplete} ${el.name} ${el.id}`));

  if (usernameField && username) set(usernameField, username);
  if (!passwordField) return usernameField ? "username_only" : "no_field";
  set(passwordField, password);
  passwordField.focus();
  return "filled";
}

async function fill({ tabId, origin, id }) {
  let response;
  try {
    // 利用者がデスクトップアプリで答えるまで、この呼び出しは返らない。
    response = await chrome.runtime.sendNativeMessage(HOST, { type: "fill", id, origin });
  } catch {
    return "unavailable";
  }
  if (response.type !== "credentials") return response.code ?? "bad_request";

  // 確認を待つ間にページが切り替わっていないか確かめる。ページの中でももう一度確かめる。
  let tab;
  try {
    tab = await chrome.tabs.get(tabId);
  } catch {
    return "navigated";
  }
  if (originOf(tab) !== origin) return "navigated";
  try {
    const [{ result }] = await chrome.scripting.executeScript({
      target: { tabId },
      func: fillPage,
      args: [origin, response.username, response.password],
    });
    return result;
  } catch {
    return "navigated";
  }
}

// パスキー。ページの中継スクリプトからの依頼を、デスクトップアプリへ渡す。
// オリジンは、ブラウザが報告した送信元（sender.url）から取る。ページの言い分は使わない。
const PASSKEY_FIELDS = {
  passkey_create: ["rp_id", "challenge", "user_name", "user_display", "user_handle", "exclude"],
  passkey_get: ["rp_id", "challenge", "allow"],
};
async function passkey(message, sender) {
  const unavailable = { type: "error", code: "unavailable" };
  const request = message.request;
  const fields = PASSKEY_FIELDS[request?.type];
  const origin = originOf({ url: sender.url });
  if (!fields || !origin || sender.frameId !== 0) return unavailable;
  const body = { type: request.type, origin };
  for (const key of fields) body[key] = request[key];
  try {
    return await chrome.runtime.sendNativeMessage(HOST, body);
  } catch {
    return unavailable;
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id === chrome.runtime.id && sender.tab && message?.type === "passkey") {
    passkey(message, sender).then(sendResponse, () => sendResponse({ type: "error", code: "unavailable" }));
    return true;
  }
  // 拡張自身のページ（ポップアップ）からの依頼だけを受ける。タブの中のスクリプトからは受けない。
  if (sender.id !== chrome.runtime.id || sender.tab || message?.type !== "fill") return false;
  if (!Number.isInteger(message.tabId) || typeof message.origin !== "string" || typeof message.id !== "string") {
    return false;
  }
  fill(message).then(sendResponse, () => sendResponse("bad_request"));
  return true;
});
