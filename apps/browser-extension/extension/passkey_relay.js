// NoHack のパスキー対応（拡張の世界で動く中継）。
// ページの世界のスクリプトから受けた要求を、拡張のバックグラウンドへ渡して応答を返す。
// オリジンはここでは決めない。バックグラウンドがブラウザの報告（sender.url）から取る。
"use strict";
window.addEventListener("message", (event) => {
  const data = event.data;
  if (event.source !== window || !data || data.nohackPasskey !== "request" || typeof data.id !== "string") return;
  const reply = (response) => window.postMessage({ nohackPasskey: "response", id: data.id, response }, location.origin);
  // 見えていないタブからの依頼は取り次がない（裏のタブが、確認の画面を何度も出させるのを防ぐ）。
  if (document.visibilityState !== "visible") return reply({ type: "error", code: "unavailable" });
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
// 欄を見分けて入力する部品は agent_page.js（nohackPage）。
function fillStep({ origin, username, password, code, submit }) {
  if (window.top !== window || location.origin !== origin) return "navigated";
  const step = typeof password === "string" ? "password" : typeof code === "string" ? "code" : "username";
  const outcome = nohackPage.fill(step, { username: username ?? "", password, code }, submit === true);
  return outcome === "changed" ? "navigated" : outcome;
}

// この読み込みの名前。ページが読み込み直されたかを、バックグラウンドが見分けるのに使う（秘密ではない）。
const NOHACK_DOC = `${Date.now()}-${Math.random()}`;

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || sender.tab || window.top !== window) return false;
  if (message?.type === "nohack_locate") {
    sendResponse({
      origin: location.origin,
      step: nohackPage.locate(),
      doc: NOHACK_DOC,
      ready: document.readyState === "complete",
    });
  } else if (message?.type === "nohack_where") sendResponse({ origin: location.origin, href: location.href });
  else if (message?.type === "nohack_fill") sendResponse(fillStep(message));
  else if (message?.type === "nohack_wipe") sendResponse(nohackPage.wipe());
  else if (message?.type === "nohack_locate_new") {
    sendResponse({ origin: location.origin, doc: NOHACK_DOC, ready: document.readyState === "complete", ...nohackPage.locateNew(message.username) });
  } else if (message?.type === "nohack_fill_new") {
    sendResponse(location.origin === message.origin ? nohackPage.fillNew(message.username, message.password) : "navigated");
  } else if (message?.type === "nohack_read_setup") {
    nohackPage.readSetup().then(
      (setup) => sendResponse({ origin: location.origin, setup }),
      () => sendResponse(null),
    );
    return true;
  } else if (message?.type === "nohack_asks_code") {
    sendResponse({ doc: NOHACK_DOC, ready: document.readyState === "complete", asks: nohackPage.asksCode() });
  } else if (message?.type === "nohack_fill_code") {
    sendResponse(location.origin === message.origin ? nohackPage.fillCode(message.code) : "navigated");
  } else if (message?.type === "nohack_submit_code") sendResponse(nohackPage.submitCode());
  else if (message?.type === "nohack_clear_code") sendResponse(nohackPage.clearCode());
  else if (message?.type === "nohack_submit_new") sendResponse(nohackPage.submitNew());
  return false;
});

// バックグラウンドを起こす。起きていれば、エージェントの依頼を待ち受ける接続を張り直す。
try {
  chrome.runtime.sendMessage({ type: "wake" }, () => void chrome.runtime.lastError);
} catch {
  // 拡張が更新された直後など。何もしない。
}
