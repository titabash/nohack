// ブラウザのパスキーの呼び出しと通信。秘密は扱わない（署名と公開の情報だけが行き来する）。
const enc = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const dec = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

export async function create(text) {
  const o = JSON.parse(text).publicKey;
  o.challenge = dec(o.challenge);
  o.user.id = dec(o.user.id);
  for (const c of o.excludeCredentials ?? []) c.id = dec(c.id);
  const made = await navigator.credentials.create({ publicKey: o });
  return JSON.stringify({
    id: made.id, rawId: enc(made.rawId), type: made.type,
    response: {
      attestationObject: enc(made.response.attestationObject), clientDataJSON: enc(made.response.clientDataJSON),
      transports: made.response.getTransports?.() ?? [],
    },
    extensions: {},
  });
}

export async function get(text) {
  const o = JSON.parse(text).publicKey;
  o.challenge = dec(o.challenge);
  for (const c of o.allowCredentials ?? []) c.id = dec(c.id);
  const made = await navigator.credentials.get({ publicKey: o });
  const r = made.response;
  return JSON.stringify({
    id: made.id, rawId: enc(made.rawId), type: made.type,
    response: {
      authenticatorData: enc(r.authenticatorData), clientDataJSON: enc(r.clientDataJSON),
      signature: enc(r.signature), userHandle: r.userHandle ? enc(r.userHandle) : null,
    },
    extensions: {},
  });
}

// 返り値は "状態番号\n本文"。
export async function send(method, path, body, session) {
  const headers = {};
  if (body) headers["content-type"] = "application/json";
  if (session) headers.authorization = `Bearer ${session}`;
  const r = await fetch(path, { method, headers, body: body || undefined, credentials: "omit" });
  return `${r.status}\n${await r.text()}`;
}

export function when(seconds) {
  return new Date(seconds * 1000).toLocaleString(undefined, { month: "long", day: "numeric", weekday: "short", hour: "numeric", minute: "2-digit" });
}
