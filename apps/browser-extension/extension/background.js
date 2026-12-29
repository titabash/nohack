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
// self.origin は文書の本当のオリジン。サイトが隔離して出しているページ（CSP の sandbox）では "null" になる。
function fillPage(expectedOrigin, username, password) {
  if (window.top !== window || self.origin !== expectedOrigin) return "navigated";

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
  // 送信元のオリジン（sender.origin）を使う。sandbox されたページは、URL がそのサイトでもオリジンは "null" で、
  // そのサイトとしては扱わない。
  const origin = typeof sender.origin === "string" && sender.origin !== "null" ? originOf({ url: sender.origin }) : null;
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
//
// パスワードは、できるだけエージェントが見ていない別のタブに入れる。同じログイン画面を背面の別のタブで開き
// （"isolate"）、入力のたびにページが落ち着くのを待ち（"settle"）、終わったらそのタブを閉じて、
// エージェントのタブを別のタブがいた場所へ進める（"finish"）。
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

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const hasField = (seen) => STEPS.includes(seen?.step);

// ページが落ち着くのを待って、その様子（場所、求めているもの）を返す。`changed` が真になる様子だけを「着いた」と見なす。
// 欄のないページは、あとから欄が出てくることがあるので、`quiet` が答える時間だけ変わらないのを見てから決める。
async function arrive(tabId, changed, quiet) {
  const deadline = Date.now() + 10000;
  let last = null;
  let candidate = null;
  let since = 0;
  while (Date.now() < deadline) {
    const seen = await ask(tabId, { type: "nohack_locate" });
    if (seen?.ready && changed(seen)) {
      if (candidate && candidate.doc === seen.doc && candidate.step === seen.step) {
        if (Date.now() - since >= (hasField(seen) ? 600 : quiet(seen))) break;
      } else {
        candidate = seen;
        since = Date.now();
      }
    } else {
      candidate = null;
    }
    last = seen;
    await sleep(250);
  }
  const seen = candidate ?? last;
  return seen ? { origin: seen.origin, outcome: hasField(seen) ? seen.step : "no_field" } : {};
}

// 開いている別のタブ（タブ → 片付けのタイマー）と、入力の直前に見たページ。
const apartTabs = new Map();
const filledAt = new Map();
async function closeApart(tabId) {
  clearTimeout(apartTabs.get(tabId));
  apartTabs.delete(tabId);
  filledAt.delete(tabId);
  try {
    await chrome.tabs.remove(tabId);
  } catch {
    // もう閉じている。
  }
}

// エージェントのタブと同じログイン画面を、背面の別のタブで開く。
async function isolate(job) {
  const where = await ask(job.tab, { type: "nohack_where" });
  if (!where || where.origin !== job.origin) return {};
  let tab;
  try {
    const agent = await chrome.tabs.get(job.tab);
    tab = await chrome.tabs.create({ url: where.href, active: false, windowId: agent.windowId, index: agent.index + 1 });
  } catch {
    return {};
  }
  // アプリが片付けを頼んでこなかったときに備える。パスワードを入れたページを残さない。
  apartTabs.set(
    tab.id,
    setTimeout(() => closeApart(tab.id), 120000),
  );
  return { tab: tab.id, ...(await arrive(tab.id, () => true, () => 2500)) };
}

// 送信のあと、別のタブが落ち着くのを待つ。
async function settle(job) {
  if (!apartTabs.has(job.tab)) return {};
  const before = filledAt.get(job.tab);
  return arrive(
    job.tab,
    (seen) => !before || seen.doc !== before.doc || seen.step !== before.step,
    // 同じ読み込みのまま欄が消えたときは、次の欄があとから出てくることがあるので、長めに待つ。
    (seen) => (before && seen.doc === before.doc ? 2500 : 1200),
  );
}

// エージェントのタブに入力したあと、送信が効くのを少し待って、欄に残った秘密を消す。
async function wipe(job) {
  const before = filledAt.get(job.tab);
  filledAt.delete(job.tab);
  const deadline = Date.now() + 3000;
  let seen = null;
  while (Date.now() < deadline) {
    await sleep(250);
    seen = await ask(job.tab, { type: "nohack_locate" });
    if (seen?.ready && (!before || seen.doc !== before.doc || seen.step !== before.step)) break;
  }
  // 移動の途中では届かないことがあるので、少しの間やり直す。
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const left = await ask(job.tab, { type: "nohack_wipe" });
    if (typeof left === "boolean") {
      const now = await ask(job.tab, { type: "nohack_locate" });
      return { outcome: left && before && now?.doc === before.doc ? "left" : "cleared" };
    }
    await sleep(250);
  }
  return { outcome: "cleared" };
}

// 別のタブを閉じる。carry なら、エージェントのタブを、別のタブがいた場所へ進める。
async function finish(job) {
  if (!apartTabs.has(job.tab)) return {};
  const there = await ask(job.tab, { type: "nohack_where" });
  await closeApart(job.tab);
  if (job.carry !== true || !Number.isInteger(job.other)) return {};
  const here = await ask(job.other, { type: "nohack_where" });
  const before = await ask(job.other, { type: "nohack_locate" });
  try {
    // 場所が同じなら、読み込み直す。
    if (there?.href && there.href !== here?.href) await chrome.tabs.update(job.other, { url: there.href });
    else await chrome.tabs.reload(job.other);
  } catch {
    return {};
  }
  return arrive(
    job.other,
    (seen) => !before || seen.doc !== before.doc,
    () => 1200,
  );
}

// 登録フォームのあるタブを決める。決め方は locate と同じ。
async function locateNew({ username }) {
  if (typeof username !== "string") return {};
  const look = (id) => ask(id, { type: "nohack_locate_new", username });
  const isForm = (seen) => typeof seen?.state === "string" && seen.state !== "no_field";
  const answer = (id, seen) => ({ origin: seen.origin, tab: id, outcome: seen.state, hints: seen.hints });
  const [front] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const here = front ? await look(front.id) : null;
  if (isForm(here)) return answer(front.id, here);
  const found = [];
  for (const tab of await chrome.tabs.query({})) {
    if (tab.id === front?.id) continue;
    const there = await look(tab.id);
    if (isForm(there)) found.push(answer(tab.id, there));
  }
  if (found.length === 1) return found[0];
  return here ? { origin: here.origin, tab: front.id, outcome: "no_field" } : {};
}

// 登録フォームが先へ進むのを待つ。別のページになったか、フォームが消えたら真。
// 読み込み直したページにまだフォームがあるのは、サイトが受け付けなかったとき。
async function movedOn(job, before, ms) {
  const deadline = Date.now() + ms;
  let settled = 0;
  while (Date.now() < deadline) {
    await sleep(250);
    const seen = await ask(job.tab, { type: "nohack_locate_new", username: job.username });
    if (!seen?.ready) {
      settled = 0;
      continue;
    }
    const form = seen.state !== "no_field";
    if (form && seen.doc === before.doc) {
      settled = 0;
      continue;
    }
    settled += 1;
    if (settled >= 3) return !form;
  }
  return false;
}

// 登録フォームに新しいパスワードを入れて送信し、欄に残ったものを消す。
async function fillNew(job) {
  const before = await ask(job.tab, { type: "nohack_locate_new", username: job.username });
  if (!before) return "navigated";
  const filled = await ask(job.tab, { type: "nohack_fill_new", origin: job.origin, username: job.username, password: job.password });
  if (filled !== "filled") return typeof filled === "string" ? filled : "navigated";
  // サイトの検査が済んで、ボタンが押せるようになるのを待つ。
  let sent = null;
  for (let attempt = 0; attempt < 6 && sent !== "submitted"; attempt += 1) {
    await sleep(250);
    sent = await ask(job.tab, { type: "nohack_submit_new" });
    // 答えが届かないのは、送信でページが移ったとき。もう一度は送信しない。
    if (sent === null) break;
  }
  const submitted = sent !== "not_submitted";
  let moved = submitted && (await movedOn(job, before, 3000));
  for (let attempt = 0; attempt < 8; attempt += 1) {
    if (typeof (await ask(job.tab, { type: "nohack_wipe" })) === "boolean") break;
    await sleep(250);
  }
  if (!submitted) return "not_submitted";
  moved ||= await movedOn(job, before, 8000);
  return moved ? "submitted" : "still_here";
}

// 2 段階認証の設定画面のあるタブを決める。前面のタブを先に見る。キー（か、キーらしい画像）のあるタブを使い、
// coded なら、確認コードの欄だけのタブでもよい。画像が本当に QR コードかは、アプリが読んで確かめる。
async function locateSetup(coded) {
  const look = async (id) => {
    const seen = await ask(id, { type: "nohack_read_setup" });
    return seen?.setup ? { origin: seen.origin, tab: id, setup: seen.setup } : null;
  };
  const fits = (found) => found && (found.setup.keys.length > 0 || found.setup.images.length > 0 || (coded && found.setup.code));
  const [front] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const here = front ? await look(front.id) : null;
  if (fits(here)) return here;
  // ほかのタブは、文字のキーか、コードの欄と画像がそろっているときだけ。
  const found = [];
  for (const tab of await chrome.tabs.query({})) {
    if (tab.id === front?.id) continue;
    const there = await look(tab.id);
    if (there && (there.setup.keys.length > 0 || (there.setup.code && (coded || there.setup.images.length > 0)))) found.push(there);
  }
  return found.length === 1 ? found[0] : {};
}

// 設定画面に確認コードを入れて送信し、欄が消えるのを待つ。
async function fillSetup(job) {
  const before = await ask(job.tab, { type: "nohack_asks_code" });
  const filled = before && (await ask(job.tab, { type: "nohack_fill_code", origin: job.origin, code: job.code }));
  if (filled !== "filled") return typeof filled === "string" ? filled : "navigated";
  let sent = null;
  for (let attempt = 0; attempt < 6 && sent !== "submitted"; attempt += 1) {
    await sleep(250);
    sent = await ask(job.tab, { type: "nohack_submit_code" });
    if (sent === null) break;
  }
  const submitted = sent !== "not_submitted";
  const deadline = Date.now() + (submitted ? 8000 : 0);
  let settled = 0;
  while (Date.now() < deadline) {
    await sleep(250);
    const seen = await ask(job.tab, { type: "nohack_asks_code" });
    if (!seen?.ready || (seen.asks && seen.doc === before.doc)) {
      settled = 0;
      continue;
    }
    settled += 1;
    if (settled < 3) continue;
    if (!seen.asks) return "submitted";
    break;
  }
  await ask(job.tab, { type: "nohack_clear_code" });
  return submitted ? "still_here" : "not_submitted";
}

async function agentJob(job) {
  const result = { type: "agent_result", job: job.job };
  if (job.action === "locate_setup" || job.action === "locate_setup_or_code") {
    return { ...result, ...(await locateSetup(job.action === "locate_setup_or_code")) };
  }
  if (job.action === "fill_setup" && Number.isInteger(job.tab) && typeof job.code === "string") return { ...result, outcome: await fillSetup(job) };
  if (job.action === "locate") return { ...result, ...(await locate()) };
  if (job.action === "locate_new") return { ...result, ...(await locateNew(job)) };
  if (job.action === "fill_new" && Number.isInteger(job.tab) && typeof job.password === "string") return { ...result, outcome: await fillNew(job) };
  if (Number.isInteger(job.tab)) {
    if (job.action === "isolate" && typeof job.origin === "string") return { ...result, ...(await isolate(job)) };
    if (job.action === "settle") return { ...result, ...(await settle(job)) };
    if (job.action === "finish") return { ...result, ...(await finish(job)) };
    if (job.action === "wipe") return { ...result, ...(await wipe(job)) };
  }
  if (job.action === "fill" && Number.isInteger(job.tab) && typeof job.origin === "string") {
    // 入力の直前のページを覚えておく（送信のあと、変わったかを見るため）。
    filledAt.set(job.tab, await ask(job.tab, { type: "nohack_locate" }));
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
