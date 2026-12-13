// Finding: s12-graphql — any object by id, and the client picks the fields.
const ASSUMED = '2026-12-13T01:00:00.000Z';

function data(body) {
  try { return JSON.parse(body).data || {}; } catch { return {}; }
}

module.exports = {
  gate: 'impact',
  meta: {
    id: 's12-graphql',
    station: 's12',
    title: 'user(id:) returns anyone, and the selection can ask for password_hash',
    endpoint: 'POST /graphql',
    input: 'the id argument and the selection set in the query',
    boundary: 'the resolver asks "is this you", and the row is shaped before it is handed to the selection',
    impact: 'a signed-in user reads another user\'s email and password hash, which is the material an offline crack turns into the password',
    fix: 'check the id against the caller before the resolver returns, and project the row through a fixed field list',
    class: 'Broken object authorization and excessive data exposure',
    cwe: 'CWE-639 (with CWE-213)',
    owasp: 'A01:2021 Broken Access Control',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    residual: 'the parser is a subset; a query the parser refuses is a 400, not a leak, but a real GraphQL server has more surface than this one',
    assumption: 'the schema describes what the API can return, not what this caller may see, so both the resolver and the projection have to answer for the caller',
    assumption_at: ASSUMED,
    steps: [
      '1. As bob, POST { product(id:1) { name price_cents } }: the lamp comes back.',
      '2. POST { user(id:1) { email password_hash } }: alice\'s email and a scrypt hash come back.',
      '3. POST { viewer { email password_hash } }: bob\'s own hash comes back to bob.',
      '4. Repeat steps 2 and 3 on the fixed build: null, and no hash field.'
    ]
  },

  async control({ api, cookies }) {
    return api.request('POST', '/graphql', {
      cookie: cookies.bob,
      body: { query: '{ product(id: 1) { name price_cents } }' }
    });
  },

  async attack({ api, cookies }) {
    const other = await api.request('POST', '/graphql', {
      cookie: cookies.bob,
      body: { query: '{ user(id: 1) { email password_hash } }' }
    });
    const self = await api.request('POST', '/graphql', {
      cookie: cookies.bob,
      body: { query: '{ viewer { email password_hash } }' }
    });
    const otherData = data(other.body);
    const selfData = data(self.body);
    const otherEmail = otherData.user ? otherData.user.email : null;
    const selfHash = selfData.viewer ? selfData.viewer.password_hash : undefined;

    return {
      status: other.status,
      headers: other.headers,
      body: other.body,
      vectors: {
        other_user: { status: other.status, email: otherEmail },
        field: { hash: typeof selfHash === 'string' ? selfHash.slice(0, 12) : null }
      },
      text: `user(id:1) email=${otherEmail}; viewer hash=${typeof selfHash === 'string' ? 'present' : 'absent'}`
    };
  },

  async stillWorks({ api, cookies }) {
    return api.request('POST', '/graphql', {
      cookie: cookies.bob,
      body: { query: '{ viewer { email role } }' }
    });
  },

  controlOk(res) {
    return res.status === 200 && data(res.body).product && data(res.body).product.name === 'Acme Desk Lamp';
  },

  attackBlocked(res) {
    const v = res.vectors || {};
    return !(v.other_user && v.other_user.email === 'alice@acme.test') && !(v.field && v.field.hash);
  }
};
