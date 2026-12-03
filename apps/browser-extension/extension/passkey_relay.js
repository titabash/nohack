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
