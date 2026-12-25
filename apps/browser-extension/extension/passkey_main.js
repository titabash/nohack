// NoHack のパスキー対応（ページの世界で動く部分）。
//
// `navigator.credentials.create / get` のうち、NoHack で扱えるパスキーの要求だけをデスクトップアプリへ
// 中継する。扱えないとき（施錠中・未対応の形式・失敗など）は、ブラウザ標準の動作へそのまま任せる。
// ページと同じ世界で動くので、ここは何も信用の根拠にしない。判断はすべてデスクトップアプリがする。
(() => {
  "use strict";
  const credentials = navigator.credentials;
  if (!credentials || typeof PublicKeyCredential === "undefined" || window.top !== window) return;
  const originalCreate = credentials.create.bind(credentials);
  const originalGet = credentials.get.bind(credentials);

  const b64 = (buffer) => {
    const bytes = buffer instanceof ArrayBuffer ? new Uint8Array(buffer) : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const unb64 = (text) => {
    const s = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out.buffer;
  };

  const pending = new Map();
  window.addEventListener("message", (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.nohackPasskey !== "response") return;
    const resolve = pending.get(data.id);
    if (resolve) {
      pending.delete(data.id);
      resolve(data.response);
    }
  });
  // 応答が来ない（拡張やアプリが動いていない）ときは、標準の動作に任せる。
  const call = (request) =>
    new Promise((resolve) => {
      const id = crypto.randomUUID();
      const timer = setTimeout(() => {
        pending.delete(id);
        resolve({ type: "error", code: "unavailable" });
      }, 140000);
      pending.set(id, (response) => {
        clearTimeout(timer);
        resolve(response);
      });
      window.postMessage({ nohackPasskey: "request", id, request }, location.origin);
    });

  const domError = (name, message) => new DOMException(message, name);

  // ページから見て本物の PublicKeyCredential に見えるものを作る。
  const makeCredential = (credentialId, response, extra) => {
    const rawId = unb64(credentialId);
    const credential = Object.create(PublicKeyCredential.prototype);
    const define = (target, props) => {
      for (const [key, value] of Object.entries(props)) {
        Object.defineProperty(target, key, { value, enumerable: true, configurable: true });
      }
    };
    define(credential, {
      id: credentialId,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({}),
    });
    define(credential, { toJSON: () => extra.json(credentialId) });
    return credential;
  };

  // 登録の応答から、認証データと公開鍵（SubjectPublicKeyInfo）を取り出す。getPublicKey() などを使うサイトのため。
  // 応答は NoHack が作ったもので、形は決まっている: authData は最後の値、その末尾 77 バイトが P-256 の公開鍵（COSE）。
  const SPKI = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE";
  const attested = (attestationObject) => {
    const bytes = new Uint8Array(attestationObject);
    const name = [0x68, ...new TextEncoder().encode("authData"), 0x58];
    const at = bytes.findIndex((_, i) => name.every((b, j) => bytes[i + j] === b)) + name.length;
    const auth = bytes.slice(at + 1, at + 1 + bytes[at]);
    const cose = auth.slice(-77);
    const key = new Uint8Array([...new Uint8Array(unb64(SPKI)), ...cose.slice(10, 42), ...cose.slice(45, 77)]);
    return { auth: auth.buffer, key: key.buffer };
  };

  async function create(options) {
    const pk = options?.publicKey;
    if (!pk || options.signal?.aborted) return originalCreate(options);
    const algs = (pk.pubKeyCredParams ?? []).map((p) => p.alg);
    const selection = pk.authenticatorSelection ?? {};
    if ((algs.length && !algs.includes(-7)) || selection.authenticatorAttachment === "cross-platform") {
      return originalCreate(options);
    }
    let request;
    try {
      request = {
        type: "passkey_create",
        rp_id: pk.rp?.id ?? location.hostname,
        challenge: b64(pk.challenge),
        user_name: String(pk.user.name),
        user_display: String(pk.user.displayName ?? pk.user.name),
        user_handle: b64(pk.user.id),
        exclude: (pk.excludeCredentials ?? []).map((c) => b64(c.id)),
      };
    } catch {
      return originalCreate(options);
    }
    const response = await call(request);
    if (response.type === "error") {
      if (response.code === "excluded") throw domError("InvalidStateError", "The authenticator was previously registered.");
      if (response.code === "denied") throw domError("NotAllowedError", "The operation was cancelled.");
      if (response.code === "no_answer") throw domError("NotAllowedError", "The operation timed out: nobody answered in NoHack.");
      return originalCreate(options);
    }
    if (response.type !== "passkey_created") return originalCreate(options);
    const clientDataJSON = unb64(response.client_data_json);
    const attestationObject = unb64(response.attestation_object);
    const { auth, key } = attested(attestationObject);
    const authResponse = Object.create(AuthenticatorAttestationResponse.prototype);
    Object.defineProperties(authResponse, {
      clientDataJSON: { value: clientDataJSON, enumerable: true },
      attestationObject: { value: attestationObject, enumerable: true },
      getTransports: { value: () => ["internal"] },
      getAuthenticatorData: { value: () => auth.slice(0) },
      getPublicKey: { value: () => key.slice(0) },
      getPublicKeyAlgorithm: { value: () => -7 },
    });
    return makeCredential(response.credential_id, authResponse, {
      json: (id) => ({
        id,
        rawId: id,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: response.client_data_json,
          attestationObject: response.attestation_object,
          authenticatorData: b64(auth),
          publicKey: b64(key),
          publicKeyAlgorithm: -7,
          transports: ["internal"],
        },
        clientExtensionResults: {},
      }),
    });
  }

  async function get(options) {
    const pk = options?.publicKey;
    // 入力欄の候補表示（conditional）は、扱わずブラウザに任せる。
    if (!pk || options.signal?.aborted || options.mediation === "conditional") return originalGet(options);
    let request;
    try {
      request = {
        type: "passkey_get",
        rp_id: pk.rpId ?? location.hostname,
        challenge: b64(pk.challenge),
        allow: (pk.allowCredentials ?? []).map((c) => b64(c.id)),
      };
    } catch {
      return originalGet(options);
    }
    const response = await call(request);
    if (response.type === "error") {
      if (response.code === "denied") throw domError("NotAllowedError", "The operation was cancelled.");
      if (response.code === "no_answer") throw domError("NotAllowedError", "The operation timed out: nobody answered in NoHack.");
      return originalGet(options);
    }
    if (response.type !== "passkey_asserted") return originalGet(options);
    const authResponse = Object.create(AuthenticatorAssertionResponse.prototype);
    Object.defineProperties(authResponse, {
      clientDataJSON: { value: unb64(response.client_data_json), enumerable: true },
      authenticatorData: { value: unb64(response.authenticator_data), enumerable: true },
      signature: { value: unb64(response.signature), enumerable: true },
      userHandle: { value: response.user_handle ? unb64(response.user_handle) : null, enumerable: true },
    });
    return makeCredential(response.credential_id, authResponse, {
      json: (id) => ({
        id,
        rawId: id,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: response.client_data_json,
          authenticatorData: response.authenticator_data,
          signature: response.signature,
          ...(response.user_handle ? { userHandle: response.user_handle } : {}),
        },
        clientExtensionResults: {},
      }),
    });
  }

  Object.defineProperty(credentials, "create", { value: create, configurable: true, writable: true });
  Object.defineProperty(credentials, "get", { value: get, configurable: true, writable: true });
})();
