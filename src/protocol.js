// Message format shared by the bank, the card, the phone app and the firmware.
// All integers are big-endian. See PROTOCOL.md.
const subtle = globalThis.crypto.subtle;
export const EC = { name: 'ECDSA', namedCurve: 'P-256' };
const SIG = { name: 'ECDSA', hash: 'SHA-256' };
export const MAGIC = Uint8Array.of(0x43, 0x50, 0x50, 0x31); // "CPP1"
export const AID = Uint8Array.of(0xf0, 0x43, 0x41, 0x52, 0x44, 0x50, 0x31); // F0 "CARDP1"
export const REQ_FIXED = 48, APPROVAL_LEN = 121, SIG_LEN = 64;
export const STATUS = { normal: 1, duress: 2 };
export const INS = { SELECT: 0xa4, INFO: 0x10, PUT: 0x20, RESULT: 0x30, CANCEL: 0x40 };
export const SW = {
  OK: 0x9000, PENDING: 0x9001, BUSY: 0x6901, LOCKED: 0x6983, BAD_BANK_SIG: 0x6984,
  DECLINED: 0x6985, NO_REQUEST: 0x6986, BAD_DATA: 0x6a80, NOT_SELECTED: 0x6999,
  WRONG_LENGTH: 0x6700, BAD_INS: 0x6d00, BAD_CLA: 0x6e00,
};

export const hex = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
export function unhex(s) {
  if (typeof s !== 'string' || s.length % 2 || /[^0-9a-f]/i.test(s)) throw new Error('bad hex');
  return Uint8Array.from(s.match(/../g) ?? [], x => parseInt(x, 16));
}
export function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
export const same = (a, b) => a.length === b.length && a.reduce((d, x, i) => d | (x ^ b[i]), 0) === 0;
export const random = n => globalThis.crypto.getRandomValues(new Uint8Array(n));
const u32 = n => Uint8Array.of(n >>> 24, n >>> 16, n >>> 8, n);
const rd32 = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
const isU32 = n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;

// Printable ASCII only: the card can draw it, and look-alike letters can't disguise a payee.
export const validPayee = s => typeof s === 'string' && /^[\x21-\x7e]([\x20-\x7e]{0,30}[\x21-\x7e])?$/.test(s);

export function encodeRequest(r) {
  if (r.cardId.length !== 8 || r.txId.length !== 8 || r.nonce.length !== 16) throw new Error('bad id length');
  if (!isU32(r.amount) || r.amount === 0) throw new Error('bad amount');
  if (!Number.isInteger(r.currency) || r.currency < 0 || r.currency > 999) throw new Error('bad currency');
  if (!isU32(r.expires)) throw new Error('bad expiry');
  if (!validPayee(r.payee)) throw new Error('bad payee');
  const name = new TextEncoder().encode(r.payee);
  return concat(MAGIC, [0x01], r.cardId, r.txId, r.nonce, u32(r.amount),
    [r.currency >> 8, r.currency & 255], u32(r.expires), [name.length], name);
}
export function decodeRequest(b) {
  if (b.length < REQ_FIXED + 1 || !same(b.slice(0, 4), MAGIC) || b[4] !== 0x01) throw new Error('bad header');
  if (b.length !== REQ_FIXED + b[47]) throw new Error('bad length');
  const r = {
    cardId: b.slice(5, 13), txId: b.slice(13, 21), nonce: b.slice(21, 37), amount: rd32(b, 37),
    currency: (b[41] << 8) | b[42], expires: rd32(b, 43), payee: String.fromCharCode(...b.slice(48)),
  };
  if (r.amount === 0 || r.currency > 999 || !validPayee(r.payee)) throw new Error('bad field');
  return r;
}

export const approvalBody = (digest, counter) => concat(MAGIC, [0x02], digest, u32(counter));
export function decodeApproval(b) {
  if (b.length !== APPROVAL_LEN || !same(b.slice(0, 4), MAGIC) || b[4] !== 0x02) throw new Error('bad approval');
  return { digest: b.slice(5, 37), counter: rd32(b, 37), body: b.slice(0, 41), tag: b.slice(41, 57), signed: b.slice(0, 57), sig: b.slice(57) };
}

export const sha256 = async b => new Uint8Array(await subtle.digest('SHA-256', b));
export const newKeyPair = () => subtle.generateKey(EC, false, ['sign', 'verify']);
export const exportPub = async k => new Uint8Array(await subtle.exportKey('raw', k));
export const importPub = b => subtle.importKey('raw', b, EC, true, ['verify']);
export const sign = async (key, b) => new Uint8Array(await subtle.sign(SIG, key, b));
export const verify = (key, sig, b) => subtle.verify(SIG, key, sig, b);
// The tag tells the bank whether the owner used the normal or the duress finger.
// Without the shared key both look like random bytes, so a phone can't tell them apart.
export async function statusTag(macKey, body, status) {
  const k = await subtle.importKey('raw', macKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', k, concat(body, [status]))).slice(0, 16);
}
export function apdu(ins, data = new Uint8Array(0)) {
  if (data.length > 255) throw new Error('APDU data too long');
  const head = ins === INS.SELECT ? [0x00, ins, 0x04, 0x00] : [0x80, ins, 0x00, 0x00];
  return data.length ? concat(head, [data.length], data, [0]) : Uint8Array.from([...head, 0]);
}
export const splitResponse = r => ({ data: r.slice(0, -2), sw: (r[r.length - 2] << 8) | r[r.length - 1] });
