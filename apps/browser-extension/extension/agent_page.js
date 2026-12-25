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
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      // 画面の外に追い出した欄や、透明な欄（人には見えない、機械よけの欄）には入力しない。
      rect.right > 0 &&
      rect.bottom > 0 &&
      style.visibility !== "hidden" &&
      style.opacity !== "0" &&
      el.getAttribute("aria-hidden") !== "true" &&
      !el.disabled &&
      !el.readOnly
    );
  };
  // ページの中の入力欄。開いている Shadow DOM の中も見る（部品で組んだログイン画面のため）。
  const inputs = (root) => {
    const found = [...root.querySelectorAll("input")];
    for (const el of root.querySelectorAll("*")) if (el.shadowRoot) found.push(...inputs(el.shadowRoot));
    return found;
  };
  const kind = (el) => (el.getAttribute("type") || "text").toLowerCase();
  const hint = (el) =>
    `${el.autocomplete} ${el.name} ${el.id} ${el.getAttribute("aria-label") ?? ""} ${el.placeholder ?? ""} ${el.labels?.[0]?.textContent ?? ""}`;
  const CODE = /otp|totp|2fa|mfa|one.?time|verif|auth.?code|pass.?code|security.?code|sms.?code|確認コード|認証コード|認証番号|ワンタイム/i;
  const USER = /user|e.?mail|login|account|identifier|メール|ユーザー|ログイン|会員|お客様番号|\bid\b/i;
  // 数字 6〜8 桁だけを受ける欄。名前に手がかりがなくても、確認コードの欄とみなす。
  const shortDigits = (el) => el.inputMode === "numeric" && el.maxLength >= 6 && el.maxLength <= 8;
  const isCode = (el) =>
    // カードのセキュリティコードなど、支払いの欄は対象外。
    !el.autocomplete.startsWith("cc-") && (el.autocomplete === "one-time-code" || CODE.test(hint(el)) || shortDigits(el));
  const isName = (el) => ["text", "email", "tel"].includes(kind(el));

  const find = () => {
    const all = inputs(document).filter(visible);
    const passwords = all.filter((el) => kind(el) === "password" && !isCode(el));
    // 「新しいパスワード」の欄には入れない。登録や変更の画面（その欄が複数ある）は、ログイン画面として扱わない。
    const current = passwords.filter((el) => el.autocomplete !== "new-password");
    const password = current[0] ?? (passwords.length === 1 ? passwords[0] : undefined);
    if (password) {
      const username = (password.form ? [...password.form.querySelectorAll("input")] : all)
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

  // ---- 登録フォーム（新しいパスワード） ----

  const SIGN_UP = /sign.?up|regist|create|join|get started|登録|新規|作成|入会|はじめる|始める/i;
  const SIGN_IN = /sign.?in|log.?in|ログイン|サインイン/i;
  // ほかのサービスのアカウントで登録するボタン。
  const ELSEWHERE = /google|apple|facebook|github|gitlab|microsoft|twitter|\bline\b|yahoo|passkey|パスキー/i;
  const deep = (root, selector) => {
    const found = [...root.querySelectorAll(selector)];
    for (const el of root.querySelectorAll("*")) if (el.shadowRoot) found.push(...deep(el.shadowRoot, selector));
    return found;
  };
  const label = (el) => `${el.textContent ?? ""} ${el.value ?? ""} ${el.getAttribute("aria-label") ?? ""}`;
  const drawn = (el) => el.getBoundingClientRect().width > 0 && getComputedStyle(el).visibility !== "hidden";
  // 登録を送信するボタン。まだ押せない（disabled の）ものも含む。
  const submitter = (form) => {
    const all = deep(document, "button, input[type=submit]").filter((el) => (el.form ?? null) === form && drawn(el) && !ELSEWHERE.test(label(el)));
    const submits = all.filter((el) => el.type === "submit");
    return submits.find((el) => SIGN_UP.test(label(el))) ?? (form && submits[0]) ?? all.find((el) => SIGN_UP.test(label(el))) ?? null;
  };

  // 新しいパスワードを決める欄（確認用を含めて 1〜2 個）のあるフォーム。
  // ログインやパスワード変更のフォームと、どれか決められないページでは null。
  const findNew = () => {
    const all = inputs(document).filter(visible);
    const groups = new Map();
    for (const el of all.filter((el) => (kind(el) === "password" || el.autocomplete === "new-password") && !isCode(el))) {
      const form = el.form ?? null;
      groups.set(form, [...(groups.get(form) ?? []), el]);
    }
    const found = [];
    for (const [form, fields] of groups) {
      const marked = fields.filter((el) => el.autocomplete === "new-password");
      // いまのパスワードも聞いているのは、変更の画面。
      if (fields.length > 2 || fields.some((el) => el.autocomplete === "current-password")) continue;
      if (marked.length === 1 && fields.length === 2 && fields[0] !== marked[0]) continue;
      const button = submitter(form);
      const says = button ? label(button) : "";
      const signsUp = SIGN_UP.test(says);
      // 印のない欄が 1 つで、ボタンが「ログイン」なら、ログイン画面。
      if (!marked.length && fields.length === 1 && !signsUp && SIGN_IN.test(says)) continue;
      found.push({ form, fields, button, score: (marked.length ? 2 : fields.length - 1) + (signsUp ? 1 : 0) });
    }
    found.sort((a, b) => b.score - a.score);
    if (!found.length || found[1]?.score === found[0].score) return null;
    const names = all.filter((el) => isName(el) && (el.form ?? null) === found[0].form && !isCode(el) && !found[0].fields.includes(el));
    return { ...found[0], names };
  };

  // ユーザー名を入れる欄と、すでに入っている値を確かめる。空の欄だけを埋める。
  const nameFields = (names, username) => {
    const same = (el) => el.value.trim().toLowerCase() === username.toLowerCase();
    const mail = username.includes("@");
    const wanted = names.filter((el) =>
      mail
        ? kind(el) === "email" || el.autocomplete === "email" || el.autocomplete === "username" || /e.?mail|メール/i.test(hint(el))
        : kind(el) !== "email" && el.autocomplete !== "email" && (el.autocomplete === "username" || /user.?(name|id)|login|account|ユーザー|\bid\b/i.test(hint(el))),
    );
    // メールアドレスのほかに、表示用のユーザー名を決めるサイトがある。その欄に別の値が入っていても、食い違いではない。
    const strict = mail ? wanted.filter((el) => kind(el) === "email" || el.autocomplete === "email" || /e.?mail|メール/i.test(hint(el))) : wanted;
    const check = strict.length ? strict : wanted;
    if (check.some((el) => el.value.trim() && !same(el))) return { conflict: true, empty: [] };
    return { conflict: false, empty: check.filter((el) => !el.value.trim()) };
  };

  // `username` のアカウントを作れる状態か: "ready" | "incomplete"（必須の欄が空いている）| "other_username" | "no_field"。
  const locateNew = (username) => {
    const found = findNew();
    if (!found) return { state: "no_field" };
    const { form, fields, names } = found;
    const limits = (key) => fields.map((el) => el[key]).filter((n) => n > 0);
    const [min, max] = [limits("minLength"), limits("maxLength")];
    const hints = {
      min: min.length ? Math.max(...min) : null,
      max: max.length ? Math.min(...max) : null,
      rules: fields.map((el) => el.getAttribute("passwordrules")).find(Boolean) ?? "",
    };
    const { conflict, empty } = nameFields(names, username);
    if (conflict) return { state: "other_username", hints };
    // 残りの必須の欄（名前、規約への同意など）は、頼む側が先に埋めておく。
    const left = form && !form.noValidate ? [...form.elements].filter((el) => el.willValidate && !el.validity.valid && !fields.includes(el) && !empty.includes(el)) : [];
    return { state: left.length ? "incomplete" : "ready", hints };
  };

  const focused = () => {
    let el = document.activeElement;
    while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement;
    return el;
  };

  // 登録フォームを送信する。欄の検査を通らないときや、ボタンが押せないときは送信しない。
  const submitNew = () => {
    const found = findNew();
    if (!found) return "not_submitted";
    const { form, button } = found;
    if (form && !form.noValidate && [...form.elements].some((el) => el.willValidate && !el.validity.valid)) return "not_submitted";
    if (button?.disabled || button?.getAttribute("aria-disabled") === "true") return "not_submitted";
    if (button) button.click();
    else if (form) form.requestSubmit();
    else return "not_submitted";
    return "submitted";
  };

  // ---- 2 段階認証の設定画面 ----

  // 画面に出ている文字のキー（Base32）。4 文字ずつ区切ったものも読む。ふつうの英文を拾わないよう、
  // 数字を含むか、すべて大文字のものだけ。
  const KEY = /(?:^|[^A-Za-z0-9+/_-])((?:[A-Z2-7]{4}[ \u00a0-]){3,31}[A-Z2-7]{1,4}|[A-Z2-7]{16,128})=*(?=$|[^A-Za-z0-9+/_-])/gi;
  const setupKeys = () => {
    const uris = deep(document, "a").map((el) => el.getAttribute("href") ?? "").filter((href) => /^otpauth:\/\//i.test(href));
    const texts = inputs(document).filter(drawn).map((el) => el.value);
    for (const el of deep(document, "body *")) {
      const size = el.textContent.length;
      if (size < 16 || size > 400 || /^(script|style|noscript|template)$/i.test(el.tagName) || !drawn(el)) continue;
      texts.push(el.innerText ?? "");
    }
    for (const text of texts) uris.push(...(text.match(/otpauth:\/\/totp\/[^\s"'<>]+/gi) ?? []));
    const found = new Set();
    for (const text of texts) {
      for (const [, key] of text.matchAll(KEY)) {
        const plain = key.replace(/[^A-Z2-7]/gi, "");
        if (plain.length >= 16 && (/[2-7]/.test(plain) || plain === plain.toUpperCase())) found.add(plain.toUpperCase());
      }
    }
    // 見出しとくっついて読めたものより、キーだけのものを使う。
    const keys = [...found].filter((key) => ![...found].some((other) => other !== key && key.includes(other)));
    return [...new Set(uris), ...keys].slice(0, 8);
  };

  // QR コードらしい画像を、白黒の画素にする。ほかのサイトから読み込んだ画像は、読めない。
  const SIDE = 320;
  const QUIET = 16;
  const pixels = async (el) => {
    let source = el;
    let [width, height] = [el.naturalWidth || el.width, el.naturalHeight || el.height];
    const vector = el instanceof SVGElement;
    if (vector) {
      const copy = el.cloneNode(true);
      const rect = el.getBoundingClientRect();
      if (!copy.getAttribute("viewBox")) copy.setAttribute("viewBox", `0 0 ${rect.width} ${rect.height}`);
      [width, height] = [SIDE, SIDE];
      copy.setAttribute("width", SIDE);
      copy.setAttribute("height", SIDE);
      copy.setAttribute("xmlns", "http://www.w3.org/2000/svg");
      copy.style.color = getComputedStyle(el).color;
      source = new Image();
      source.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(new XMLSerializer().serializeToString(copy))}`;
      await Promise.race([source.decode(), new Promise((_, no) => setTimeout(() => no(new Error("slow")), 1500))]);
    }
    const largest = Math.max(width, height);
    if (!(largest > 0)) return null;
    // 小さい画像は、にじまないよう整数倍にする。
    const scale = largest <= SIDE ? Math.floor(SIDE / largest) : SIDE / largest;
    const [w, h] = [Math.round(width * scale), Math.round(height * scale)];
    const canvas = document.createElement("canvas");
    [canvas.width, canvas.height] = [w + QUIET * 2, h + QUIET * 2];
    const pen = canvas.getContext("2d", { willReadFrequently: true });
    pen.fillStyle = "#fff";
    pen.fillRect(0, 0, canvas.width, canvas.height);
    pen.imageSmoothingEnabled = scale < 1;
    pen.drawImage(source, QUIET, QUIET, w, h);
    const { data } = pen.getImageData(0, 0, canvas.width, canvas.height);
    const light = new Uint8Array(data.length / 4);
    let [low, high] = [255, 0];
    for (let i = 0; i < light.length; i += 1) {
      light[i] = (data[i * 4] * 3 + data[i * 4 + 1] * 6 + data[i * 4 + 2]) / 10;
      low = Math.min(low, light[i]);
      high = Math.max(high, light[i]);
    }
    if (high - low < 40) return null;
    let bits = "";
    for (let i = 0; i < light.length; i += 8) {
      let byte = 0;
      for (let j = 0; j < 8; j += 1) byte = (byte << 1) | (i + j < light.length && light[i + j] < (low + high) / 2 ? 1 : 0);
      bits += byte.toString(16).padStart(2, "0");
    }
    return { width: canvas.width, height: canvas.height, bits };
  };
  const setupImages = async () => {
    const square = deep(document, "img, canvas, svg").filter((el) => {
      const { width, height } = el.getBoundingClientRect();
      return width >= 80 && Math.abs(width - height) <= width * 0.2 && drawn(el);
    });
    const area = (el) => el.getBoundingClientRect().width;
    const found = [];
    // 応答の大きさの上限があるので、2 枚まで。
    for (const el of square.sort((a, b) => area(b) - area(a)).slice(0, 6)) {
      const image = await pixels(el).catch(() => null);
      if (image) found.push(image);
      if (found.length === 2) break;
    }
    return found;
  };

  // 確認コードを送信するボタン。欄に近いものから探す。
  const VERIFY = /verif|confirm|enable|activat|turn.?on|continue|next|submit|done|finish|set.?up|確認|認証|有効|次へ|完了|登録|送信|設定する/i;
  const OTHER = /cancel|back|copy|skip|resend|can.?t|cannot|download|show|キャンセル|戻る|コピー|スキップ|再送|できない|表示/i;
  const codeButton = (el) => {
    for (let near = el.form ?? el.parentElement; near; near = near.parentElement ?? near.getRootNode()?.host ?? null) {
      const all = [...near.querySelectorAll("button, input[type=submit], [role=button]")].filter((b) => drawn(b) && !OTHER.test(label(b)));
      const hit = all.find((b) => VERIFY.test(label(b))) ?? (near === el.form ? all.find((b) => b.type === "submit") : null);
      if (hit) return hit;
    }
    return null;
  };
  const codeFields = () => {
    const typed = inputs(document).filter((el) => visible(el) && ["text", "tel", "number", "password"].includes(kind(el)));
    const boxes = typed.filter((el) => el.maxLength === 1);
    if (boxes.length >= 6 && boxes.length <= 8) return { fields: boxes, boxes: boxes.length };
    const code = typed.find(isCode);
    if (code) return { fields: [code], boxes: 0 };
    // 名前に手がかりのない欄は、それ 1 つだけで、近くに確認のボタンがあるときだけ。
    const plain = typed.filter((el) => kind(el) !== "password");
    return plain.length === 1 && codeButton(plain[0]) ? { fields: plain, boxes: 0 } : null;
  };
  const clearCode = () => {
    for (const el of codeFields()?.fields ?? []) set(el, "");
    return true;
  };

  // 入力した秘密（パスワード・確認コード）を欄から消す。見えている欄に残っていたら真（送信できていない）。
  const wipe = () => {
    let left = false;
    for (const el of inputs(document)) {
      const secret = kind(el) === "password" || el.autocomplete === "current-password" || el.autocomplete === "new-password" || el.maxLength === 1 || isCode(el);
      if (!secret) continue;
      if (el.value) {
        if (visible(el)) left = true;
        set(el, "");
      }
      // フレームワークが属性にも値を写すことがある。
      el.removeAttribute("value");
    }
    return left;
  };

  return {
    locate: () => find().step,
    wipe,
    locateNew,
    submitNew,

    // 2 段階認証の設定画面。キーの読み取り、コードの欄の有無、入力、送信。
    readSetup: async () => ({ keys: setupKeys(), images: await setupImages(), code: codeFields() !== null }),
    asksCode: () => codeFields() !== null,
    clearCode,
    // デバッグ接続が使う。`index` 番目の欄にカーソルを置く。コードは渡さない。
    prepareCode: (index) => {
      const found = codeFields();
      const target = found?.fields[index];
      if (!target) return { state: "no_field" };
      target.focus();
      target.select();
      return { state: focused() === target ? "ready" : "no_field", boxes: found.boxes };
    },
    // 拡張が使う。
    fillCode: (code) => {
      const found = codeFields();
      if (!found || (found.boxes && found.boxes !== code.length)) return "no_field";
      found.fields.forEach((el, i) => {
        el.focus();
        set(el, found.boxes ? code[i] : code);
      });
      return "filled";
    },
    submitCode: () => {
      const found = codeFields();
      // コードがそろうと、自分で送信するサイト。
      if (!found) return "submitted";
      const el = found.fields[0];
      const button = codeButton(el);
      if (button?.disabled || button?.getAttribute("aria-disabled") === "true") return "not_submitted";
      if (button) button.click();
      else if (el.form) el.form.requestSubmit();
      else return "not_submitted";
      return "submitted";
    },

    // 拡張が使う。登録フォームのユーザー名（空いていれば）と、新しいパスワードを入れる。送信は submitNew。
    fillNew: (username, password) => {
      const { state } = locateNew(username);
      if (state !== "ready") return state;
      const { fields, names } = findNew();
      for (const el of nameFields(names, username).empty) set(el, username);
      for (const el of fields) {
        el.focus();
        set(el, password);
      }
      focused()?.blur();
      return "filled";
    },

    // デバッグ接続が使う。ユーザー名を入れ、`index` 番目のパスワード欄にカーソルを置く。パスワードは渡さない。
    prepareNew: (username, index) => {
      if (index === 0) {
        const { state } = locateNew(username);
        if (state !== "ready") return { state };
      }
      const found = findNew();
      const target = found?.fields[index];
      if (!target) return { state: "no_field" };
      if (index === 0) for (const el of nameFields(found.names, username).empty) set(el, username);
      target.focus();
      target.select();
      return { state: focused() === target ? "typing" : "no_field", fields: found.fields.length };
    },
    // 欄から離れたときに検査するサイトのために、カーソルを外す。
    leave: () => {
      focused()?.blur();
      return true;
    },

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
    check: () => (focused() instanceof HTMLInputElement ? focused().value.length : -1),
  };
})();
