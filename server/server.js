// Lab bank over HTTP, no dependencies. Bytes travel as hex strings in JSON.
// HOST=0.0.0.0 lets a phone on the same Wi-Fi reach it. Traffic is not encrypted.
import http from 'node:http';
import { timingSafeEqual, createHash, randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { Bank, BankError } from '../src/bank.js';
import { hex, unhex } from '../src/protocol.js';

export async function makeServer({ token, bank }) {
  const h = s => createHash('sha256').update(s ?? '').digest();
  const admin = q => { if (!timingSafeEqual(h(q.headers['x-admin-token']), h(token))) throw new BankError('admin_token_required'); };
  const bytes = s => { try { return unhex(s); } catch { throw new BankError('bad_hex'); } };
  const body = async q => {
    let s = '';
    for await (const c of q) { s += c; if (s.length > 4096) throw new BankError('too_large'); }
    try { const o = JSON.parse(s); if (o && typeof o === 'object') return o; } catch {}
    throw new BankError('bad_json');
  };
  const routes = [
    ['POST', /^\/api\/cards$/, async q => { admin(q); const r = await bank.personalise(bytes((await body(q)).publicKey)); return { cardId: hex(r.cardId), macKey: hex(r.macKey), bankPublicKey: hex(r.bankPub) }; }],
    ['POST', /^\/api\/cards\/([0-9a-f]{16})\/(freeze|unfreeze)$/, async (q, id, op) => { admin(q); bank.freeze(id, op === 'freeze'); return { ok: true }; }],
    ['POST', /^\/api\/payments$/, async q => { const r = await bank.createPayment(await body(q)); return { ...r, request: hex(r.request) }; }],
    ['GET', /^\/api\/payments\/([0-9a-f]{16})$/, async (q, id) => bank.publicView(id)],
    ['POST', /^\/api\/payments\/([0-9a-f]{16})\/approval$/, async (q, id) => bank.submitApproval(id, bytes((await body(q)).approval))],
    ['GET', /^\/api\/admin\/log$/, async q => { admin(q); return bank.log; }],
  ];
  return http.createServer(async (q, s) => {
    const send = (code, o, type = 'application/json') => { s.writeHead(code, { 'content-type': type + '; charset=utf-8', 'cache-control': 'no-store' }); s.end(type === 'text/html' ? o : JSON.stringify(o)); };
    try {
      const path = q.url.split('?')[0];
      if (q.method === 'GET' && path === '/') return send(200, await readFile(fileURLToPath(new URL('../web/card-prototype.html', import.meta.url))), 'text/html');
      for (const [m, re, f] of routes) { const x = q.method === m && path.match(re); if (x) return send(200, await f(q, ...x.slice(1))); }
      send(404, { error: 'not_found' });
    } catch (e) {
      if (e instanceof BankError) return send(e.code === 'admin_token_required' ? 401 : 400, { error: e.code });
      console.error(e); send(500, { error: 'internal' });
    }
  });
}
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const token = process.env.ADMIN_TOKEN || randomBytes(12).toString('hex');
  const host = process.env.HOST || '127.0.0.1', port = +(process.env.PORT || 8080);
  (await makeServer({ token, bank: await Bank.create() })).listen(port, host, () => console.log(`Lab bank on http://${host}:${port}\nAdmin token: ${token}`));
}
