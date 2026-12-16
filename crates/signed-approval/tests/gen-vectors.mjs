// 互換テストのベクトルを作る（JavaScript 実装 = aegis-vault の src/core/signed.ts と同じ規則）。
// 使い方: node tests/gen-vectors.mjs <aegis-vault の絶対パス> > tests/vectors.json
// 署名の前置きだけは NoHack 用（nohack-approval-v1）。Rust 側のテストが同じ値を再計算して照合する。
import { createHash } from 'node:crypto'
const root = process.argv[2]
const { p256 } = await import(`${root}/node_modules/@noble/curves/nist.js`)

function canonical(v) {
  if (v === null) return 'null'
  switch (typeof v) {
    case 'string': return JSON.stringify(v)
    case 'boolean': return v ? 'true' : 'false'
    case 'number': return JSON.stringify(v)
    default:
      if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']'
      return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}'
  }
}
const sha256Hex = (s) => createHash('sha256').update(s).digest('hex')
const hash = (f) => sha256Hex(canonical({ v: 1, requestId: f.requestId, nonce: f.nonce, expiresAt: f.expiresAt, operation: f.operation }))
const msg = (h) => new TextEncoder().encode(`nohack-approval-v1|approve|${h}`)
const hex = (u) => Buffer.from(u).toString('hex')

const canonicalCases = [
  { name: 'order', value: { b: 1, a: [true, null, 'x'], c: { z: 1, y: 2 } } },
  { name: 'escapes', value: { s: 'line\nbreak\t"quote"\\ \u0001 \u007f / é 日本語 😀' } },
  { name: 'utf16-order', value: { '😀': 1, '￿': 2, 'a': 3 } },
  { name: 'ints', value: { n: [0, -1, 9007199254740991, 1700000000000] } },
  { name: 'empty', value: { a: {}, b: [] } },
]

const sk = Uint8Array.from({ length: 32 }, (_, i) => i + 1)
const pk = p256.getPublicKey(sk, false)
const ops = [
  { name: 'use-http', operation: { kind: 'use', op: 'http', agentId: 'agent-1', itemId: 'it_1', origin: 'https://api.example.com', method: 'POST', path: '/v1/x?y=1', bodyHash: 'ab'.repeat(32), summary: 'POST https://api.example.com/v1/x with item it_1' } },
  { name: 'admin-params', operation: { kind: 'admin', op: 'item.origins', itemId: 'it_2', params: { add: ['https://a.example', 'https://日本.example'], limit: 3, flags: { x: true } }, summary: '日本語の説明 "quoted"' } },
]
const requests = ops.map((o, i) => {
  const r = { requestId: `req-${i}`, nonce: `nonce-${i}`, expiresAt: 1700000060000 + i, operation: o.operation }
  const h = hash(r)
  const sig = p256.sign(msg(h), sk, { prehash: true })
  const n = p256.Point.Fn.ORDER
  const s = BigInt('0x' + hex(sig.slice(32)))
  const high = new Uint8Array(sig); high.set(Uint8Array.from(Buffer.from((n - s).toString(16).padStart(64, '0'), 'hex')), 32)
  if (!p256.verify(high, msg(h), pk, { prehash: true, lowS: false })) throw new Error('high-S must verify in the reference')
  return { name: o.name, ...r, hash: h, signatureLow: hex(sig), signatureHigh: hex(high) }
})

console.log(JSON.stringify({
  publicKey: hex(pk),
  canonical: canonicalCases.map((c) => ({ name: c.name, value: c.value, expected: canonical(c.value) })),
  requests,
}, null, 2))
