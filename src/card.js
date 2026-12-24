// Virtual card. It speaks the same APDUs as the planned NFC firmware.
import { AID, apdu, approvalBody, concat, decodeRequest, exportPub, importPub, INS, newKeyPair, same, sha256, sign, SIG_LEN, statusTag, STATUS, SW, verify } from './protocol.js';

export class Card {
  static async create(opts = {}) {
    const c = new Card();
    c.now = opts.now ?? (() => Date.now());
    c.settleMs = opts.settleMs ?? 1000;   // ignore fingers until the screen has been readable this long
    c.timeoutMs = opts.timeoutMs ?? 60000;
    c.keys = await newKeyPair();
    c.pub = await exportPub(c.keys.publicKey);
    c.counter = 0; c.fails = 0; c.locked = false; c.selected = false; c.working = false;
    c.state = 'blank'; c.request = null; c.result = null; c.onchange = () => {};
    return c;
  }
  async load({ cardId, macKey, bankPub }) {
    this.cardId = cardId; this.macKey = macKey; this.bankKey = await importPub(bankPub);
    this.set('idle');
  }
  set(state) { this.state = state; this.onchange(state); }
  tick() { if (this.state === 'waiting' && !this.working && this.now() - this.shownAt > this.timeoutMs) { this.request = null; this.set('declined'); } }

  async transmit(cmd) {
    const reply = (sw, data = new Uint8Array(0)) => concat(data, [sw >> 8, sw & 255]);
    if (cmd.length < 4) return reply(SW.WRONG_LENGTH);
    const [cla, ins] = cmd;
    let data = new Uint8Array(0);
    if (cmd.length > 5) {
      const n = cmd[4];
      if (cmd.length !== 5 + n && cmd.length !== 6 + n) return reply(SW.WRONG_LENGTH);
      data = cmd.slice(5, 5 + n);
    }
    if (cla === 0x00 && ins === INS.SELECT) { this.selected = same(data, AID); return reply(this.selected ? SW.OK : 0x6a82); }
    if (cla !== 0x80) return reply(SW.BAD_CLA);
    if (!this.selected || this.state === 'blank') return reply(SW.NOT_SELECTED);
    this.tick();
    if (ins === INS.INFO) return reply(SW.OK, concat([1], this.cardId));
    if (ins === INS.PUT) return reply(await this.put(data));
    if (ins === INS.CANCEL) {
      if (this.working) return reply(SW.BUSY);
      this.request = this.result = null;
      if (!this.locked) this.set('idle');
      return reply(SW.OK);
    }
    if (ins === INS.RESULT) {
      if (this.locked) return reply(SW.LOCKED);
      if (this.state === 'waiting') return reply(SW.PENDING);
      if (this.state === 'approved') return reply(SW.OK, this.result);
      return reply(this.state === 'declined' ? SW.DECLINED : SW.NO_REQUEST);
    }
    return reply(SW.BAD_INS);
  }

  async put(data) {
    if (this.locked) return SW.LOCKED;
    if (this.state === 'waiting' || this.working) return SW.BUSY; // never swap a request on screen
    this.working = true;
    try {
      if (data.length <= SIG_LEN) return SW.BAD_DATA;
      const bytes = data.slice(0, -SIG_LEN);
      if (!await verify(this.bankKey, data.slice(-SIG_LEN), bytes)) return SW.BAD_BANK_SIG;
      let r;
      try { r = decodeRequest(bytes); } catch { return SW.BAD_DATA; }
      if (!same(r.cardId, this.cardId)) return SW.BAD_DATA;
      this.request = r; this.requestBytes = bytes; this.result = null; this.shownAt = this.now();
      this.set('waiting');
      return SW.OK;
    } finally { this.working = false; }
  }

  // Called by the fingerprint sensor: 'owner', 'duress' or anything else.
  async finger(who) {
    this.tick();
    if (this.state !== 'waiting' || this.working) return 'ignored';
    if (this.now() - this.shownAt < this.settleMs) return 'too_soon';
    if (who !== 'owner' && who !== 'duress') {
      if (++this.fails >= 3) { this.locked = true; this.request = null; this.set('locked'); return 'locked'; }
      this.onchange(this.state);
      return 'no_match';
    }
    this.working = true;
    try {
      this.fails = 0;
      this.counter += 1; // the firmware must store this before signing
      const body = approvalBody(await sha256(this.requestBytes), this.counter);
      const signed = concat(body, await statusTag(this.macKey, body, STATUS[who === 'duress' ? 'duress' : 'normal']));
      this.result = concat(signed, await sign(this.keys.privateKey, signed));
      this.set('approved');
      return 'approved';
    } finally { this.working = false; }
  }
  decline() { if (this.state === 'waiting' && !this.working) { this.request = null; this.set('declined'); } }
}
export { apdu };
