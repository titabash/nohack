// NoHack のパスキー対応（拡張の世界で動く中継）。
// ページの世界のスクリプトから受けた要求を、拡張のバックグラウンドへ渡して応答を返す。
// オリジンはここでは決めない。バックグラウンドがブラウザの報告（sender.url）から取る。
"use strict";
window.addEventListener("message", (event) => {
  const data = event.data;
  if (event.source !== window || !data || data.nohackPasskey !== "request" || typeof data.id !== "string") return;
  const reply = (response) => window.postMessage({ nohackPasskey: "response", id: data.id, response }, location.origin);
  try {
    chrome.runtime.sendMessage({ type: "passkey", request: data.request }, (response) => {
      reply(chrome.runtime.lastError || !response ? { type: "error", code: "unavailable" } : response);
    });
  } catch {
    reply({ type: "error", code: "unavailable" });
  }
});

// エージェントの依頼による入力。デスクトップアプリが利用者の許可を取ったあと、バックグラウンドが頼んでくる。
// 受け付けるのは、この拡張のバックグラウンドからの依頼だけ。ページからは呼べない。
const visibleField = (el) => {
  const rect = el.getBoundingClientRect();
  const style = getComputedStyle(el);
  return rect.width > 0 && rect.height > 0 && style.visibility !== "hidden" && !el.disabled && !el.readOnly;
};
const passwordFieldOf = () => [...document.querySelectorAll('input[type="password"]')].find(visibleField);

function fillLogin({ origin, username, password, submit }) {
  if (window.top !== window || location.origin !== origin) return "navigated";
  const set = (el, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const passwordField = passwordFieldOf();
  if (!passwordField) return "no_field";
  const usernameField = [...(passwordField.form ?? document).querySelectorAll("input")]
    .filter((el) => ["text", "email", "tel", ""].includes(el.getAttribute("type") ?? "") && visibleField(el))
    .filter((el) => el.compareDocumentPosition(passwordField) & Node.DOCUMENT_POSITION_FOLLOWING)
    .pop();
  if (usernameField && username) set(usernameField, username);
  set(passwordField, password);
  passwordField.focus();
  if (!submit) return "filled";
  // 入力したら、そのまま送信する。パスワードがページに残る時間を短くするため。
  const form = passwordField.form;
  const button = (form ?? document).querySelector('button[type="submit"], input[type="submit"], button:not([type])');
  if (form) form.requestSubmit(button && button.form === form ? button : undefined);
  else if (button) button.click();
  else return "filled";
  return "submitted";
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || sender.tab || window.top !== window) return false;
  if (message?.type === "nohack_locate") sendResponse({ origin: location.origin, hasField: Boolean(passwordFieldOf()) });
  else if (message?.type === "nohack_fill") sendResponse(fillLogin(message));
  return false;
});

// バックグラウンドを起こす。起きていれば、エージェントの依頼を待ち受ける接続を張り直す。
try {
  chrome.runtime.sendMessage({ type: "wake" }, () => void chrome.runtime.lastError);
} catch {
  // 拡張が更新された直後など。何もしない。
}
