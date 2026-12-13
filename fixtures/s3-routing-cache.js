// Finding: s3-routing-cache — the gate reads a different path than the router,
// and the cache stores a page built from a header.
const ASSUMED = '2026-12-13T01:00:00.000Z';

module.exports = {
  gate: 'impact',
  meta: {
    id: 's3-routing-cache',
    station: 's3',
    title: 'A routing header walks past the staff gate, and one request poisons the product page',
    endpoint: 'GET /dashboard with X-Original-URL, GET /products with X-Forwarded-Host',
    input: 'the X-Original-URL and X-Forwarded-Host request headers',
    boundary: 'the gate and the router must agree on one path, and a cached page must not be built from a header',
    impact: 'a signed-in user reads the staff area with no role, and every visitor gets a product page whose buy links point at the attacker host',
    fix: 'gate on the path the router will use, for every method, and keep headers out of a cached body',
    class: 'Routing bypass and web cache poisoning',
    cwe: 'CWE-863 Incorrect Authorization (with CWE-644)',
    owasp: 'A01:2021 Broken Access Control',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N',
    residual: 'the cache is still shared between visitors; any future header that reaches the body reopens it',
    assumption: 'a proxy in front of the app may route on a header, so the app must decide on the path the router uses, not the raw URL',
    assumption_at: ASSUMED,
    steps: [
      '1. Sign in as alice (admin) and GET /staff: 200 with the staff page.',
      '2. As bob, GET /dashboard with X-Original-URL: /staff.',
      '3. The answer is 200 with the staff page, while GET /staff as bob is 403.',
      '4. Clear the cache, GET /products with X-Forwarded-Host: evil.example, then GET /products with no header.',
      '5. The second answer still carries evil.example in its buy links.',
      '6. Repeat steps 1 and 4 on the fixed build: /staff is 200 for alice, and no page names evil.example.'
    ]
  },

  async control({ api, cookies }) {
    return api.request('GET', '/staff', { cookie: cookies.alice });
  },

  async attack({ api, cookies }) {
    const staff = await api.request('GET', '/dashboard', {
      cookie: cookies.bob,
      headers: { 'X-Original-URL': '/staff' }
    });
    await api.request('POST', '/lab/cache/clear', { cookie: cookies.bob });
    const poison = await api.request('GET', '/products', { headers: { 'X-Forwarded-Host': 'evil.example' } });
    const victim = await api.request('GET', '/products');
    const reached = String(staff.body).includes('Staff area');
    const poisoned = String(poison.body).includes('evil.example');
    const served = String(victim.body).includes('evil.example');
    return {
      status: staff.status,
      headers: staff.headers,
      body: staff.body,
      vectors: { staff: { status: staff.status, reached }, cache: { poisoned, served_to_victim: served } },
      text: `header staff ${staff.status} reached=${reached}; cache poisoned=${served}`
    };
  },

  async stillWorks({ api, cookies }) {
    return api.request('GET', '/products', { cookie: cookies.bob });
  },

  controlOk(res) {
    return res.status === 200 && String(res.body).includes('Staff area');
  },

  attackBlocked(res) {
    const v = res.vectors || {};
    const staffStopped = !(v.staff && v.staff.reached);
    const cacheStopped = !(v.cache && (v.cache.poisoned || v.cache.served_to_victim));
    return staffStopped && cacheStopped;
  }
};
