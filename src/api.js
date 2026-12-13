// api.js — the HTTP client a submission is handed as `ctx.api`.
//
// It is deliberately the same surface the lab's own pipeline uses
// (scripts/lib/api.js): request, login (with the MFA step), upload. A finding
// written against the lab runs here unchanged.
const http = require('node:http');

function createApi(base) {
  const origin = new URL(base);

  function request(method, urlPath, { body, raw, headers = {}, cookie } = {}) {
    return new Promise((resolve, reject) => {
      const payload = raw != null ? raw : (body == null ? null : JSON.stringify(body));
      const req = http.request(origin.origin + urlPath, {
        method,
        headers: {
          ...(payload
            ? {
                'Content-Type': raw != null ? headers['content-type'] : 'application/json',
                'Content-Length': Buffer.byteLength(payload)
              }
            : {}),
          ...(cookie ? { Cookie: cookie } : {}),
          ...headers
        }
      }, (res) => {
        let text = '';
        res.on('data', (c) => { text += c; });
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: text }));
      });
      req.on('error', reject);
      if (payload) req.write(payload);
      req.end();
    });
  }

  function cookieOf(res) {
    const raw = res.headers['set-cookie'];
    return raw ? String(raw[0] || raw).split(';')[0] : null;
  }

  async function lastOutboxCode(label) {
    const res = await request('GET', '/lab/outbox');
    // The outbox renders newest first, so the first match is the newest code.
    const all = [...res.body.matchAll(new RegExp(label + ': (\\d{6})', 'g'))];
    return all.length ? all[0][1] : null;
  }

  async function login(email, password) {
    const first = await request('POST', '/login', { body: { email, password, next: '/dashboard' } });
    const cookie = cookieOf(first);
    if (first.headers.location === '/mfa') {
      const code = await lastOutboxCode('Code');
      await request('POST', '/mfa', { body: { code }, cookie });
    }
    return cookie;
  }

  function upload(filename, type, content, build) {
    const boundary = '----check' + Date.now() + Math.random().toString(16).slice(2);
    const raw = Buffer.concat([
      Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: ${type}\r\n\r\n`),
      Buffer.from(content),
      Buffer.from(`\r\n--${boundary}--\r\n`)
    ]);
    return request('POST', '/upload', {
      raw,
      headers: { 'content-type': `multipart/form-data; boundary=${boundary}`, ...(build ? { 'x-lab-build': build } : {}) }
    });
  }

  return { request, login, upload, base: origin.origin };
}

// One line for the verdict, and the whole thing for the record.
function summarise(res) {
  if (!res || typeof res !== 'object') return String(res);
  const bits = [`status ${res.status}`];
  if (res.upload_status != null) bits.push(`upload ${res.upload_status}`);
  if (res.headers && res.headers['content-type']) bits.push(String(res.headers['content-type']));
  if (res.headers && res.headers.location) bits.push('-> ' + res.headers.location);
  if (res.vectors) bits.push('vectors ' + JSON.stringify(res.vectors).slice(0, 140));
  let body = String(res.body == null ? '' : res.body).replace(/\s+/g, ' ').trim();
  if (body.startsWith('<!doctype') || body.startsWith('<html')) body = body.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
  if (body) bits.push(body.slice(0, 110));
  return bits.join(' ');
}

module.exports = { createApi, summarise };
