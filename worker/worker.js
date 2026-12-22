// Oksana Brenzovych shop: creates monobank invoices and notifies Telegram after payment.
// Secrets (Cloudflare Worker settings): MONO_TOKEN, TG_BOT_TOKEN, TG_CHAT_ID
// Variables: SITE_ORIGIN, PRICE_EUR, SHIPPING_EUR, SCARF_COUNT, WORKER_URL
// KV binding: ORDERS

const cors = (env) => ({
  'Access-Control-Allow-Origin': env.SITE_ORIGIN,
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
});
const json = (env, obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', ...cors(env) } });

const clean = (s, n) => String(s || '').replace(/[<>]/g, '').trim().slice(0, n);

async function tg(env, text) {
  const r = await fetch(`https://api.telegram.org/bot${env.TG_BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: env.TG_CHAT_ID, text, disable_web_page_preview: true }),
  });
  return r.ok;
}

// monobank signs webhooks with ECDSA P-256 / SHA-256; signature is DER, WebCrypto wants r||s
function derToRaw(der) {
  let o = 2; if (der[1] & 0x80) o += der[1] & 0x7f;
  const rl = der[o + 1]; let r = der.slice(o + 2, o + 2 + rl); o += 2 + rl;
  const sl = der[o + 1]; let s = der.slice(o + 2, o + 2 + sl);
  const fix = (x) => { while (x.length > 32 && x[0] === 0) x = x.slice(1); const out = new Uint8Array(32); out.set(x, 32 - x.length); return out; };
  const raw = new Uint8Array(64); raw.set(fix(r), 0); raw.set(fix(s), 32); return raw;
}
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function verify(env, bodyText, sigB64) {
  const pk = await fetch('https://api.monobank.ua/api/merchant/pubkey', { headers: { 'X-Token': env.MONO_TOKEN } }).then((r) => r.json());
  const pem = atob(pk.key).replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, '');
  const key = await crypto.subtle.importKey('spki', b64(pem), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(b64(sigB64)), new TextEncoder().encode(bodyText));
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors(env) });

    if (url.pathname === '/order' && req.method === 'POST') {
      let b; try { b = await req.json(); } catch { return json(env, { error: 'bad json' }, 400); }
      const items = [...new Set((b.items || []).map(Number))].filter((i) => Number.isInteger(i) && i >= 0 && i < Number(env.SCARF_COUNT));
      const name = clean(b.name, 80), contact = clean(b.contact, 120), address = clean(b.address, 300);
      if (!items.length || !name || !contact || !address) return json(env, { error: 'missing fields' }, 400);
      const total = items.length * Number(env.PRICE_EUR) + Number(env.SHIPPING_EUR);
      const ref = 'BR' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
      const order = { ref, items, name, contact, address, total, notified: false, created: new Date().toISOString() };
      const r = await fetch('https://api.monobank.ua/api/merchant/invoice/create', {
        method: 'POST',
        headers: { 'X-Token': env.MONO_TOKEN, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          amount: Math.round(total * 100), ccy: 978,
          merchantPaymInfo: {
            reference: ref,
            destination: `Scarves by Oksana Brenzovych (${items.length})`,
            basketOrder: items.map((i) => ({ name: `Scarf No. ${i + 1}`, qty: 1, sum: Number(env.PRICE_EUR) * 100, code: String(i + 1) })),
          },
          redirectUrl: env.SITE_ORIGIN + '/#shop',
          webHookUrl: env.WORKER_URL + '/webhook',
          validity: 3600,
        }),
      });
      const d = await r.json();
      if (!r.ok || !d.pageUrl) return json(env, { error: 'payment provider error' }, 502);
      order.invoiceId = d.invoiceId;
      await env.ORDERS.put(ref, JSON.stringify(order), { expirationTtl: 60 * 60 * 24 * 90 });
      await env.ORDERS.put('inv:' + d.invoiceId, ref, { expirationTtl: 60 * 60 * 24 * 90 });
      return json(env, { pageUrl: d.pageUrl });
    }

    if (url.pathname === '/webhook' && req.method === 'POST') {
      const text = await req.text();
      const ok = await verify(env, text, req.headers.get('X-Sign') || '').catch(() => false);
      if (!ok) return new Response('bad signature', { status: 401 });
      const ev = JSON.parse(text);
      if (ev.status !== 'success') return new Response('ok');
      const ref = ev.reference || (await env.ORDERS.get('inv:' + ev.invoiceId));
      const raw = ref && (await env.ORDERS.get(ref));
      if (!raw) return new Response('unknown order');
      const o = JSON.parse(raw);
      if (o.notified) return new Response('ok');
      const sent = await tg(env,
        `Нове оплачене замовлення ${o.ref}\n\nХустки: ${o.items.map((i) => '№' + (i + 1)).join(', ')}\nСума: ${o.total} EUR (оплачено)\n\nІм'я: ${o.name}\nКонтакт: ${o.contact}\nАдреса: ${o.address}`);
      if (sent) { o.notified = true; await env.ORDERS.put(ref, JSON.stringify(o), { expirationTtl: 60 * 60 * 24 * 90 }); }
      return new Response(sent ? 'ok' : 'retry', { status: sent ? 200 : 500 });
    }
    return new Response('Not found', { status: 404 });
  },
};
