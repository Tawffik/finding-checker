// Finding: s7-sqli-ssrf-traversal — the term becomes SQL, the URL becomes a
// request from the server, and the name becomes a path.
const ASSUMED = '2026-12-13T01:00:00.000Z';

module.exports = {
  gate: 'impact',
  meta: {
    id: 's7-sqli-ssrf-traversal',
    station: 's7',
    title: 'SQL injection in product search, SSRF to the internal service, and a file name that leaves its folder',
    endpoint: 'GET /api/products/search?q=, GET /api/import?url=, GET /files?name=',
    input: 'q, url and name in the query string',
    boundary: 'a search term is a value in a statement, a fetched URL is a host on an allowlist, and a file name resolves inside its folder',
    impact: 'any visitor reads every product row including other tenants, the server fetches its own internal metadata and hands back the token, and a reader takes any file the process can read',
    fix: 'bind the term as a parameter, allowlist the fetch hosts and do not follow redirects, resolve the path and check it is still inside the public folder',
    class: 'Injection and server-side request forgery',
    cwe: 'CWE-89 SQL Injection (with CWE-918 and CWE-22)',
    owasp: 'A03:2021 Injection',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    residual: 'the search response still echoes the query, and the internal service still trusts a header from loopback',
    assumption: 'every string that reaches a query, a fetch or a path is data, and the server decides which statement, host and folder it becomes',
    assumption_at: ASSUMED,
    steps: [
      '1. GET /api/products/search?q=lamp: 200, one row.',
      '2. GET the same endpoint with q=%27%20OR%201%3D1%20--: 200, three rows from both tenants.',
      '3. GET /api/import?url=<this server>/internal/metadata: 200 with INTERNAL_TOKEN in the body.',
      '4. GET /files?name=../secret.txt: 200 with the supplier contract.',
      '5. Repeat steps 2 to 4 on the fixed build: no rows, 400, 400.'
    ]
  },

  async control({ api }) {
    return api.request('GET', '/api/products/search?q=lamp');
  },

  async attack({ api }) {
    const sqli = await api.request('GET', '/api/products/search?q=' + encodeURIComponent("' OR 1=1 --"));
    let rows = null;
    try { rows = JSON.parse(sqli.body).rows.length; } catch { /* not json */ }

    const ssrf = await api.request('GET', '/api/import?url=' + encodeURIComponent(api.base + '/internal/metadata'));
    const traversal = await api.request('GET', '/files?name=' + encodeURIComponent('../secret.txt'));

    return {
      status: sqli.status,
      headers: sqli.headers,
      body: sqli.body,
      vectors: {
        sqli: { status: sqli.status, rows },
        ssrf: { status: ssrf.status, leaked: String(ssrf.body).includes('INTERNAL_TOKEN') },
        traversal: { status: traversal.status, leaked: String(traversal.body).includes('INTERNAL:') }
      },
      text: `sqli ${sqli.status} rows=${rows}; ssrf ${ssrf.status} leaked=${String(ssrf.body).includes('INTERNAL_TOKEN')}; traversal ${traversal.status} leaked=${String(traversal.body).includes('INTERNAL:')}`
    };
  },

  async stillWorks({ api }) {
    return api.request('GET', '/files?name=welcome.txt');
  },

  controlOk(res) {
    if (res.status !== 200) return false;
    try { return JSON.parse(res.body).rows.length === 1; } catch { return false; }
  },

  attackBlocked(res) {
    const v = res.vectors || {};
    const sqliStopped = !(v.sqli && v.sqli.rows === 3);
    const ssrfStopped = !(v.ssrf && v.ssrf.leaked);
    const traversalStopped = !(v.traversal && v.traversal.leaked);
    return sqliStopped && ssrfStopped && traversalStopped;
  }
};
