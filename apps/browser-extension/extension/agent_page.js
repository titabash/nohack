// NoHack: ログイン画面が「いま何を求めているか」を見分けて、そこに入力する部品。
//
// 拡張（ページごとの隔離された世界）と、デスクトップアプリ（デバッグ接続の隔離された世界）が、
// 同じこのファイルを使う。ページのスクリプトからは呼べない。
//
// 段階は 3 つ: "username"（ユーザー名だけの画面）、"password"、"code"（確認コード・2FA）。
"use strict";
const nohackPage = (() => {
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.visibility !== "hidden" && !el.disabled && !el.readOnly;
  };
  const kind = (el) => (el.getAttribute("type") || "text").toLowerCase();
  const hint = (el) =>
    `${el.autocomplete} ${el.name} ${el.id} ${el.getAttribute("aria-label") ?? ""} ${el.placeholder ?? ""}`;
  const CODE = /otp|totp|2fa|mfa|one.?time|verif|auth.?code|pass.?code|security.?code|確認コード|認証コード/i;
  const USER = /user|e.?mail|login|account|identifier|メール|ユーザー/i;
  const isCode = (el) => el.autocomplete === "one-time-code" || CODE.test(hint(el));
  const isName = (el) => ["text", "email", "tel"].includes(kind(el));

  const find = () => {
    const all = [...document.querySelectorAll("input")].filter(visible);
    const password = all.find((el) => kind(el) === "password" && !isCode(el));
    if (password) {
      const username = [...(password.form ?? document).querySelectorAll("input")]
        .filter((el) => isName(el) && visible(el))
        .filter((el) => el.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING)
        .pop();
      return { step: "password", field: password, username };
    }
    const typed = all.filter((el) => ["text", "tel", "number", "password"].includes(kind(el)));
    // 1 文字ずつの箱が並ぶ形の確認コード。
    const boxes = typed.filter((el) => el.maxLength === 1);
    if (boxes.length >= 6 && boxes.length <= 8) return { step: "code", boxes };
    const code = typed.find(isCode);
    if (code) return { step: "code", field: code };
    const username = all
      .filter(isName)
      .find((el) => ["username", "email"].includes(el.autocomplete) || kind(el) === "email" || USER.test(hint(el)));
    return username ? { step: "username", field: username } : { step: "no_field" };
  };

  // フレームワークが値の変更を検知できるよう、標準のセッターとイベントを使う。
  const set = (el, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const submitFrom = (el) => {
    const form = el.form;
    const button = (form ?? document).querySelector('button[type="submit"], input[type="submit"], button:not([type])');
    if (form) form.requestSubmit(button && button.form === form ? button : undefined);
    else if (button) button.click();
    else return false;
    return true;
  };
  const mismatch = (found) => (found.step === "no_field" ? "no_field" : "changed");

  return {
    locate: () => find().step,

    // 拡張が使う。すべてここで入力して、送信まで行う。
    fill: (step, values, submit) => {
      const found = find();
      if (found.step !== step) return mismatch(found);
      let last = found.field;
      if (step === "password") {
        if (found.username && values.username) set(found.username, values.username);
        set(found.field, values.password);
      } else if (step === "username") {
        set(found.field, values.username);
      } else if (found.boxes) {
        const digits = [...values.code];
        if (digits.length !== found.boxes.length) return "no_field";
        found.boxes.forEach((box, i) => set(box, digits[i]));
        last = found.boxes[found.boxes.length - 1];
      } else {
        set(found.field, values.code);
      }
      last.focus();
      // 入力したら、そのまま送信する。秘密がページに残る時間を短くするため。
      return submit && submitFrom(last) ? "submitted" : "filled";
    },

    // デバッグ接続が使う。秘密でないもの（ユーザー名）だけを入れ、秘密を打ち込む欄にカーソルを置く。
    // 秘密そのものは、このスクリプトには渡さない（キー入力として別に届く）。
    prepare: (step, username, box) => {
      const found = find();
      if (found.step !== step) return { state: mismatch(found) };
      if (step === "username") {
        set(found.field, username);
        found.field.focus();
        return { state: "done" };
      }
      if (step === "password" && found.username && username) set(found.username, username);
      const target = found.boxes ? found.boxes[box] : found.field;
      if (!target) return { state: "no_field" };
      target.focus();
      target.select();
      return { state: document.activeElement === target ? "ready" : "no_field", boxes: found.boxes?.length ?? 0 };
    },

    // カーソルのある欄に何文字入っているか。中身は返さない。
    check: () => (document.activeElement instanceof HTMLInputElement ? document.activeElement.value.length : -1),
  };
})();
