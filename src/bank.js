// Simulated bank. Holds everything in memory. For lab use only.
import { decodeApproval, encodeRequest, exportPub, hex, importPub, newKeyPair, random, same, sha256, sign, statusTag, STATUS, validPayee, verify, concat } from './protocol.js';

export class BankError extends Error { constructor(code) { super(code); this.code = code; } }

export class Bank {
  static async create(opts = {}) {
    const b = new Bank();
    b.now = opts.now ?? (() => Math.floor(Date.now() / 1000));
    b.ttl = opts.ttl ?? 120;
    b.limit = opts.limit ?? 100000;
    b.keys = await newKeyPair();
    b.pub = await exportPub(b.keys.publicKey);
    b.cards = new Map(); b.payments = new Map(); b.log = [];
    return b;
  }
  note(event, extra = {}) { this.log.push({ at: this.now(), event, ...extra }); }

  // Registers a card's public key. The card keeps its private key.
  async personalise(pubBytes, balance = 250000) {
    let key;
    try { key = await importPub(pubBytes); } catch { throw new BankError('bad_public_key'); }
    const cardId = random(8), macKey = random(32);
    this.cards.set(hex(cardId), { key, macKey, balance, frozen: false, alert: false, counter: 0 });
    this.note('card_issued', { card: hex(cardId) });
    return { cardId, macKey, bankPub: this.pub };
  }
  card(id) { const c = this.cards.get(id); if (!c) throw new BankError('unknown_card'); return c; }
  freeze(id, on = true) { this.card(id).frozen = !!on; this.note(on ? 'card_frozen' : 'card_unfrozen', { card: id }); }

  async createPayment({ card, amount, payee, currency = 978 }) {
    const c = this.card(card);
    if (!Number.isInteger(amount) || amount <= 0) throw new BankError('bad_amount');
    if (!validPayee(payee)) throw new BankError('bad_payee');
    if (currency !== 978) throw new BankError('unsupported_currency');
    if (c.frozen) throw new BankError('card_frozen');
    if (amount > this.limit) throw new BankError('over_limit');
    const txId = random(8), expires = this.now() + this.ttl;
    const request = encodeRequest({ cardId: Uint8Array.from(card.match(/../g), x => parseInt(x, 16)), txId, nonce: random(16), amount, currency, expires, payee });
    const id = hex(txId), signed = concat(request, await sign(this.keys.privateKey, request));
    this.payments.set(id, { id, card, amount, payee, expires, digest: await sha256(request), state: 'pending' });
    this.note('payment_created', { payment: id, amount, payee });
    return { id, request: signed, expires };
  }

  // Checks an approval. All checks that matter are repeated after the last await,
  // so two copies sent at the same moment can't both be paid.
  async submitApproval(id, bytes) {
    const p = this.payments.get(id);
    const refuse = code => { this.note('approval_refused', { payment: id, reason: code }); throw new BankError(code); };
    if (!p) refuse('unknown_payment');
    let a;
    try { a = decodeApproval(bytes); } catch { refuse('malformed_approval'); }
    const c = this.card(p.card);
    if (!same(a.digest, p.digest)) refuse('approval_is_for_another_payment');
    if (!await verify(c.key, a.sig, a.signed)) refuse('bad_card_signature');
    const duress = same(a.tag, await statusTag(c.macKey, a.body, STATUS.duress));
    if (!duress && !same(a.tag, await statusTag(c.macKey, a.body, STATUS.normal))) refuse('bad_status_tag');

    if (p.state !== 'pending') refuse('already_used');
    if (this.now() > p.expires) { p.state = 'expired'; refuse('expired'); }
    if (a.counter <= c.counter) refuse('old_counter');
    if (c.frozen) refuse('card_frozen');
    if (p.amount > c.balance && !duress) refuse('insufficient_funds');
    c.counter = a.counter;
    if (duress) {
      p.state = 'held'; c.alert = true;
      this.note('duress_alert', { payment: id, card: p.card });
    } else {
      p.state = 'paid'; c.balance -= p.amount;
      this.note('payment_paid', { payment: id, amount: p.amount });
    }
    return this.publicView(id);
  }
  // What shops and phones may see. A held payment looks like a paid one.
  publicView(id) {
    const p = this.payments.get(id);
    if (!p) throw new BankError('unknown_payment');
    const expired = p.state === 'pending' && this.now() > p.expires;
    return { id, amount: p.amount, payee: p.payee, state: p.state === 'held' ? 'paid' : expired ? 'expired' : p.state };
  }
}
