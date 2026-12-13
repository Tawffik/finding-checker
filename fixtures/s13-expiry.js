// Finding: s13-expiry — the token carries exp, and the verifier never reads it.
//
// The clock is moved, not slept: the token is sixteen minutes old to the
// verifier, which is exactly what a real wait would present to it.
const ASSUMED = '2026-12-13T01:00:00.000Z';
const AGE_MS = 16 * 60 * 1000;

async function tokenFor(api) {
  const res = await api.request('POST', '/api/token', {
    body: { email: 'bob@globex.test', password: 'bob123' }
  });
  try { return JSON.parse(res.body).token; } catch { return null; }
}

module.exports = {
  gate: 'impact',
  meta: {
    id: 's13-expiry',
    station: 's13',
    title: 'A token still works sixteen minutes after its exp',
    endpoint: 'GET /api/whoami',
    input: 'the exp claim, which the verifier is free to ignore',
    boundary: 'exp is a claim the server issued, and the server has to read it',
    impact: 'a token copied from a shared laptop or a log keeps working after its fifteen-minute life, so a password change is the only thing that ends it',
    fix: 'compare payload.exp with the clock and refuse a token without one',
    class: 'Broken token verification',
    cwe: 'CWE-613 Insufficient Session Expiration',
    owasp: 'A07:2021 Identification and Authentication Failures',
    cvss: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N',
    residual: 'there is no revocation list; expiry is the only thing that ends a token early',
    assumption: 'a claim that is issued and never read is documentation, not a control',
    assumption_at: ASSUMED,
    steps: [
      '1. POST /api/token with bob\'s password: 200, expires_in 900.',
      '2. Use the token at once on /api/whoami: bob.',
      '3. Move the clock sixteen minutes and use the same token: 200 on the vulnerable build.',
      '4. Repeat step 3 on the fixed build: 401.'
    ]
  },

  async control({ api }) {
    const token = await tokenFor(api);
    return api.request('GET', '/api/whoami', { headers: { authorization: 'Bearer ' + token } });
  },

  async attack({ api, clock }) {
    const token = await tokenFor(api);
    clock.advance(AGE_MS);
    const res = await api.request('GET', '/api/whoami', { headers: { authorization: 'Bearer ' + token } });
    return { status: res.status, headers: res.headers, body: res.body, text: `token aged ${AGE_MS / 60000} minutes: ${res.status}` };
  },

  controlOk(res) {
    try { return res.status === 200 && JSON.parse(res.body).user.email === 'bob@globex.test'; } catch { return false; }
  },

  attackBlocked(res) {
    return res.status !== 200;
  }
};
