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

// エージェント（AI）の依頼による入力。
// デスクトップアプリが「作業」を出すのを待ち、前面のタブの場所を答えたり、タブに入力したりする。
// どの項目を使うか、許可するかはアプリが決める。ここは、ブラウザの報告を伝えて、言われたタブに入れるだけ。
// パスワードや確認コードを受け取るのは、アプリで利用者が許可したあとだけ。ページへ渡したら手放す。
async function ask(tabId, message) {
  try {
    return await chrome.tabs.sendMessage(tabId, message, { frameId: 0 });
  } catch {
    return null;
  }
}

// 対象のタブを決める。前面のタブに入力できる欄があればそれ。なければ、欄のあるタブが 1 つだけのときに限ってそれ。
// outcome は、そのページが求めているもの: "username" | "password" | "code" | "no_field"。
const STEPS = ["username", "password", "code"];
async function locate() {
  const [front] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const here = front ? await ask(front.id, { type: "nohack_locate" }) : null;
  if (STEPS.includes(here?.step)) return { origin: here.origin, tab: front.id, outcome: here.step };
  const found = [];
  for (const tab of await chrome.tabs.query({})) {
    if (tab.id === front?.id) continue;
    const there = await ask(tab.id, { type: "nohack_locate" });
    if (STEPS.includes(there?.step)) found.push({ origin: there.origin, tab: tab.id, outcome: there.step });
  }
  if (found.length === 1) return found[0];
  return here ? { origin: here.origin, tab: front.id, outcome: "no_field" } : {};
}

async function agentJob(job) {
  const result = { type: "agent_result", job: job.job };
  if (job.action === "locate") return { ...result, ...(await locate()) };
  if (job.action === "fill" && Number.isInteger(job.tab) && typeof job.origin === "string") {
    const outcome = await ask(job.tab, {
      type: "nohack_fill",
      origin: job.origin,
      username: job.username,
      password: job.password,
      code: job.code,
      submit: job.submit === true,
    });
    return { ...result, outcome: typeof outcome === "string" ? outcome : "navigated" };
  }
  return { ...result, outcome: "bad_request" };
}

let agentPort = null;
function agentConnect() {
  if (agentPort) return;
  let port;
  try {
    port = chrome.runtime.connectNative(HOST);
  } catch {
    return;
  }
  agentPort = port;
  const wait = () => {
    try {
      port.postMessage({ type: "agent_wait" });
    } catch {
      // 切れている。onDisconnect が片付ける。
    }
  };
  port.onMessage.addListener((message) => {
    if (message?.type === "agent_job") {
      agentJob(message).then(
        (result) => port.postMessage(result),
        () => port.postMessage({ type: "agent_result", job: message.job, outcome: "bad_request" }),
      );
    } else if (message?.type === "error") {
      // アプリが動いていない、など。少し置いてから待ち直す。
      setTimeout(wait, 5000);
    } else {
      wait();
    }
  });
  port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    agentPort = null;
  });
  wait();
}
chrome.runtime.onStartup.addListener(agentConnect);
chrome.runtime.onInstalled.addListener(agentConnect);
agentConnect();

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // ページを開くたびに届く合図。接続が切れていたら張り直す。
  if (sender.id === chrome.runtime.id && message?.type === "wake") {
    agentConnect();
    return false;
  }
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
