// Fixed inputs and expected bytes, for checking the Android and firmware versions.
import { writeFileSync } from 'node:fs';
import { createPrivateKey, createPublicKey, sign as nsign } from 'node:crypto';
import { approvalBody, concat, encodeRequest, hex, sha256, statusTag, STATUS, unhex } from '../src/protocol.js';
const seq = (n, from) => Uint8Array.from({ length: n }, (_, i) => from + i);
// Published test keys: never use them on a device.
const key = d => createPrivateKey({ format: 'der', type: 'sec1', key: Buffer.from('30310201010420' + d + 'a00a06082a8648ce3d030107', 'hex') });
const pub = k => { const j = createPublicKey(k).export({ format: 'jwk' }); return '04' + Buffer.from(j.x, 'base64url').toString('hex') + Buffer.from(j.y, 'base64url').toString('hex'); };
const sig = (k, b) => nsign('sha256', b, { key: k, dsaEncoding: 'ieee-p1363' }).toString('hex');
const bankD = '11'.repeat(32), cardD = '22'.repeat(32), bank = key(bankD), card = key(cardD), macKey = seq(32, 0x40);
const f = { cardId: seq(8, 0x01), txId: seq(8, 0x11), nonce: seq(16, 0x21), amount: 90000, currency: 978, expires: 1800000000, payee: 'Example Shop' };
const request = encodeRequest(f), digest = await sha256(request), body = approvalBody(digest, 7);
const out = { note: 'ECDSA signatures are randomised: verify the ones here, do not compare new ones with them.',
  input: { cardId: hex(f.cardId), txId: hex(f.txId), nonce: hex(f.nonce), amount: f.amount, currency: f.currency, expires: f.expires, payee: f.payee, counter: 7, macKey: hex(macKey), bankPrivateKey: bankD, cardPrivateKey: cardD },
  bankPublicKey: pub(bank), cardPublicKey: pub(card), request: hex(request), requestSignature: sig(bank, request), requestDigest: hex(digest), approvalBody: hex(body) };
for (const s of ['normal', 'duress']) { const signed = concat(body, await statusTag(macKey, body, STATUS[s])); out[s] = { tag: hex(signed.slice(41)), approval: hex(signed) + sig(card, signed) }; }
writeFileSync(new URL('./vectors.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
