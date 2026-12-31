// Relay for Rami's resume visit counter.
// Passes visits on to GoatCounter for visitors whose browser blocks goatcounter.com.
// It stores nothing and only accepts requests from the resume site.
const GOATCOUNTER = 'https://ramiassaad.goatcounter.com/count';
const SITE = 'https://ramiassaad009.github.io';

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const cors = { 'Access-Control-Allow-Origin': SITE, 'Access-Control-Allow-Methods': 'GET, POST, OPTIONS' };
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (url.pathname !== '/v') return new Response('Not found', { status: 404 });

    // Only pass on visits from the resume site.
    const from = request.headers.get('Origin') || request.headers.get('Referer') || '';
    if (from && !from.startsWith(SITE)) return new Response('Not allowed', { status: 403, headers: cors });

    const headers = new Headers();
    for (const h of ['User-Agent', 'Accept-Language', 'Referer']) {
      const v = request.headers.get(h);
      if (v) headers.set(h, v);
    }
    // Tell GoatCounter who the real visitor is, so country and region stay right.
    const ip = request.headers.get('CF-Connecting-IP');
    if (ip) { headers.set('X-Forwarded-For', ip); headers.set('X-Real-Ip', ip); }

    const r = await fetch(GOATCOUNTER + url.search, { method: request.method === 'POST' ? 'POST' : 'GET', headers });
    return new Response(r.body, { status: r.status, headers: { ...cors, 'Content-Type': r.headers.get('Content-Type') || 'text/plain', 'Cache-Control': 'no-store' } });
  },
};
