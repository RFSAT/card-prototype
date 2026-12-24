import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Bank } from '../src/bank.js';
import { Card } from '../src/card.js';
import { AID, apdu, concat, decodeApproval, decodeRequest, hex, importPub, INS, splitResponse, SW, unhex, verify } from '../src/protocol.js';
import { makeServer } from '../server/server.js';

async function setup(opts = {}) {
  const t = { s: 1_800_000_000 };
  const bank = await Bank.create({ now: () => t.s, ...opts });
  const card = await Card.create({ now: () => t.s * 1000 });
  await card.load(await bank.personalise(card.pub));
  const send = async (ins, d) => splitResponse(await card.transmit(apdu(ins, d)));
  assert.equal((await send(INS.SELECT, AID)).sw, SW.OK);
  const id = hex(card.cardId);
  const pay = (amount = 2500, payee = 'Example Shop') => bank.createPayment({ card: id, amount, payee });
  const approve = async (p, who = 'owner') => {
    await send(INS.CANCEL); assert.equal((await send(INS.PUT, p.request)).sw, SW.OK);
    t.s += 2; assert.equal(await card.finger(who), 'approved');
    const r = await send(INS.RESULT); assert.equal(r.sw, SW.OK); return r.data;
  };
  return { t, bank, card, send, id, pay, approve, acct: bank.cards.get(id) };
}
const code = c => e => e.code === c;

test('honest payment is paid once', async () => {
  const x = await setup(), p = await x.pay();
  assert.equal((await x.send(INS.PUT, p.request)).sw, SW.OK);
  assert.equal(x.card.request.amount, 2500);
  assert.equal((await x.send(INS.RESULT)).sw, SW.PENDING);
  const a = await x.approve(p);
  assert.equal((await x.bank.submitApproval(p.id, a)).state, 'paid');
  assert.equal(x.acct.balance, 247500);
  await assert.rejects(x.bank.submitApproval(p.id, a), code('already_used'));
  assert.equal(x.acct.balance, 247500);
});
test('two copies sent at once are paid once', async () => {
  const x = await setup(), p = await x.pay(), a = await x.approve(p);
  const r = await Promise.allSettled(Array.from({ length: 10 }, () => x.bank.submitApproval(p.id, a)));
  assert.equal(r.filter(y => y.status === 'fulfilled').length, 1);
  assert.equal(x.acct.balance, 247500);
});
test('changing any request byte stops the card', async () => {
  const x = await setup(), p = await x.pay();
  for (let i = 0; i < p.request.length; i++) {
    const b = p.request.slice(); b[i] ^= 1;
    assert.equal((await x.send(INS.PUT, b)).sw, SW.BAD_BANK_SIG, 'byte ' + i);
  }
  assert.equal(x.card.state, 'idle');
});
test('changing any approval byte stops the bank', async () => {
  const x = await setup(), p = await x.pay(), a = await x.approve(p);
  for (let i = 0; i < a.length; i++) { const b = a.slice(); b[i] ^= 1; await assert.rejects(x.bank.submitApproval(p.id, b), undefined, 'byte ' + i); }
  assert.equal(x.acct.balance, 250000);
  assert.equal((await x.bank.submitApproval(p.id, a)).state, 'paid');
});
test('an approval cannot be moved to another payment', async () => {
  const x = await setup(), a = await x.approve(await x.pay()), q = await x.pay(50000, 'Attacker');
  await assert.rejects(x.bank.submitApproval(q.id, a), code('approval_is_for_another_payment'));
});
test('duress looks paid outside, moves no money', async () => {
  const x = await setup(), p = await x.pay(), a = await x.approve(p, 'duress');
  assert.deepEqual(await x.bank.submitApproval(p.id, a), { id: p.id, amount: 2500, payee: 'Example Shop', state: 'paid' });
  assert.equal(x.acct.balance, 250000); assert.equal(x.acct.alert, true);
  assert.equal(x.bank.payments.get(p.id).state, 'held');
});
test('request on screen cannot be swapped, early finger is ignored', async () => {
  const x = await setup(), p = await x.pay(), q = await x.pay(90000);
  await x.send(INS.PUT, p.request);
  assert.equal((await x.send(INS.PUT, q.request)).sw, SW.BUSY);
  assert.equal(await x.card.finger('owner'), 'too_soon');
});
test('three wrong fingers lock the card', async () => {
  const x = await setup(), p = await x.pay(); await x.send(INS.PUT, p.request); x.t.s += 2;
  assert.equal(await x.card.finger('stranger'), 'no_match'); await x.card.finger('stranger');
  assert.equal(await x.card.finger('stranger'), 'locked');
  assert.equal(await x.card.finger('owner'), 'ignored');
  await x.send(INS.CANCEL);
  assert.equal((await x.send(INS.PUT, p.request)).sw, SW.LOCKED);
});
test('declining, timeout, expiry, freeze, funds and limits', async () => {
  const x = await setup(); let p = await x.pay(); await x.send(INS.PUT, p.request); x.card.decline();
  assert.equal((await x.send(INS.RESULT)).sw, SW.DECLINED);
  await x.send(INS.PUT, p.request); x.t.s += 61; assert.equal((await x.send(INS.RESULT)).sw, SW.DECLINED);
  p = await x.pay(); let a = await x.approve(p); x.t.s += 200; await assert.rejects(x.bank.submitApproval(p.id, a), code('expired'));
  p = await x.pay(); a = await x.approve(p); x.bank.freeze(x.id); await assert.rejects(x.bank.submitApproval(p.id, a), code('card_frozen'));
  await assert.rejects(x.pay(), code('card_frozen')); x.bank.freeze(x.id, false);
  await assert.rejects(x.pay(100001), code('over_limit'));
  for (let i = 0; i < 2; i++) { p = await x.pay(100000); await x.bank.submitApproval(p.id, await x.approve(p)); }
  p = await x.pay(100000); a = await x.approve(p); await assert.rejects(x.bank.submitApproval(p.id, a), code('insufficient_funds'));
  assert.equal(x.acct.balance, 50000);
});
test('another card or bank is refused', async () => {
  const x = await setup(), y = await setup();
  assert.equal((await x.send(INS.PUT, (await y.pay()).request)).sw, SW.BAD_BANK_SIG);
  const c2 = await Card.create(); await c2.load(await x.bank.personalise(c2.pub)); await c2.transmit(apdu(INS.SELECT, AID));
  assert.equal(splitResponse(await c2.transmit(apdu(INS.PUT, (await x.pay()).request))).sw, SW.BAD_DATA);
});
test('bad input never throws in the card', async () => {
  const x = await setup();
  for (let i = 0; i < 3000; i++) { const b = crypto.getRandomValues(new Uint8Array(i % 40)); if (b.length > 1 && i % 2) { b[0] = 0x80; b[1] = [16, 32, 48, 64][i % 4]; } const r = await x.card.transmit(b); assert.ok(r.length >= 2); }
  await assert.rejects(x.pay(100, 'Exаmple'), code('bad_payee'));
  for (const n of [0, -1, 1.5, '5', NaN, 2 ** 33]) await assert.rejects(x.pay(n));
});
test('vectors decode and verify', async () => {
  const v = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url)));
  assert.equal(decodeRequest(unhex(v.request)).amount, 90000);
  assert.ok(await verify(await importPub(unhex(v.bankPublicKey)), unhex(v.requestSignature), unhex(v.request)));
  for (const s of ['normal', 'duress']) { const a = decodeApproval(unhex(v[s].approval)); assert.equal(a.counter, 7); assert.ok(await verify(await importPub(unhex(v.cardPublicKey)), a.sig, a.signed)); }
});
test('full payment over HTTP', async t => {
  const srv = await makeServer({ token: 'secret', bank: await Bank.create() });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); t.after(() => srv.close());
  const url = 'http://127.0.0.1:' + srv.address().port + '/api';
  const post = async (p, b, h = {}) => { const r = await fetch(url + p, { method: 'POST', body: JSON.stringify(b), headers: h }); return [r.status, await r.json()]; };
  const card = await Card.create({ settleMs: 0 });
  assert.equal((await post('/cards', { publicKey: hex(card.pub) }))[0], 401);
  const [, c] = await post('/cards', { publicKey: hex(card.pub) }, { 'x-admin-token': 'secret' });
  await card.load({ cardId: unhex(c.cardId), macKey: unhex(c.macKey), bankPub: unhex(c.bankPublicKey) });
  const [, p] = await post('/payments', { card: c.cardId, amount: 1234, payee: 'Example Shop' });
  await card.transmit(apdu(INS.SELECT, AID)); await card.transmit(apdu(INS.PUT, unhex(p.request))); await card.finger('owner');
  const { data } = splitResponse(await card.transmit(apdu(INS.RESULT)));
  assert.deepEqual(await post(`/payments/${p.id}/approval`, { approval: hex(data) }), [200, { id: p.id, amount: 1234, payee: 'Example Shop', state: 'paid' }]);
  assert.deepEqual(await post(`/payments/${p.id}/approval`, { approval: hex(data) }), [400, { error: 'already_used' }]);
  assert.deepEqual(await post('/payments', { card: 5 }), [400, { error: 'unknown_card' }]);
  assert.equal((await fetch(url + '/admin/log')).status, 401);
});
