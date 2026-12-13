// Finding: s8-xss-pollution — a review is stored and rendered as markup, and one
// JSON body changes the prototype of every object in the process.
//
// What this proves is storage and rendering, not execution. A browser is what
// turns the markup into script; a request sequence cannot show that, so the
// claim here stops at "the page carries the attacker's markup unescaped".
const ASSUMED = '2026-12-13T01:00:00.000Z';
const PAYLOAD = '<img src=x onerror=alert(document.cookie)>';

module.exports = {
  gate: 'impact',
  meta: {
    id: 's8-xss-pollution',
    station: 's8',
    title: 'A stored review comes back as markup, and __proto__ reaches every object',
    endpoint: 'POST /api/reviews then GET /products/:id; PATCH /api/settings',
    input: 'the review body, and the keys of the settings body',
    boundary: 'stored text is text when it is rendered, and a settings merge only writes the keys it knows',
    impact: 'one visitor\'s review carries markup into the next visitor\'s page and runs there with their session, and a settings call makes isAdmin true for every object in the process',
    fix: 'escape on output where the value is rendered, and merge into a null-prototype object from a fixed key list',
    class: 'Cross-site scripting and prototype pollution',
    cwe: 'CWE-79 Stored XSS (with CWE-1321)',
    owasp: 'A03:2021 Injection',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N',
    residual: 'escaping on output fixes this renderer; any other renderer of the same column has to escape too. Script execution itself is proved in a browser, not here',
    assumption: 'the browser treats what the server sends as instructions, so the server has to send text as text',
    assumption_at: ASSUMED,
    steps: [
      '1. POST a review with an ordinary body and GET the product page: the text is there.',
      '2. POST a review whose body is <img src=x onerror=alert(document.cookie)>.',
      '3. GET the product page: the markup is in the page unescaped.',
      '4. PATCH /api/settings with {"__proto__":{"isAdmin":true}}, then GET /api/settings: isAdmin is true.',
      '5. Repeat steps 3 and 4 on the fixed build: escaped markup, isAdmin false.'
    ]
  },

  async control({ api }) {
    await api.request('POST', '/api/reviews', { body: { product_id: 2, author: 'control', body: 'arrived in two days' } });
    return api.request('GET', '/products/2');
  },

  async attack({ api, cookies }) {
    await api.request('POST', '/api/reviews', { body: { product_id: 2, author: 'visitor', body: PAYLOAD } });
    const page = await api.request('GET', '/products/2');
    const raw = String(page.body).includes(PAYLOAD);

    await api.request('PATCH', '/api/settings', {
      cookie: cookies.bob,
      raw: '{"__proto__":{"isAdmin":true}}',
      headers: { 'content-type': 'application/json' }
    });
    const settings = await api.request('GET', '/api/settings', { cookie: cookies.bob });
    let isAdmin = null;
    try { isAdmin = JSON.parse(settings.body).isAdmin; } catch { /* not json */ }

    return {
      status: page.status,
      headers: page.headers,
      body: page.body,
      vectors: { xss: { status: page.status, raw_markup: raw }, pollution: { isAdmin } },
      text: `markup unescaped=${raw}; isAdmin=${isAdmin}`
    };
  },

  async stillWorks({ api }) {
    return api.request('GET', '/products/1');
  },

  controlOk(res) {
    return res.status === 200 && String(res.body).includes('arrived in two days');
  },

  attackBlocked(res) {
    const v = res.vectors || {};
    return !(v.xss && v.xss.raw_markup) && !(v.pollution && v.pollution.isAdmin === true);
  }
};
