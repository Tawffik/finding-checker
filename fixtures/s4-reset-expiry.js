// Finding: s4-reset-expiry — a reset token is still valid fifteen minutes later.
//
// This module waits. The lab's reset TTL is 15 minutes and it is not a value a
// submission may change, so the proof takes 16 minutes per arm. That is the
// honest cost of the claim; shortening it would prove nothing.
const ASSUMED = '2026-12-13T01:00:00.000Z';
const AGE_MS = 16 * 60 * 1000;

async function requestToken(api) {
  await api.request('POST', '/reset/request', { body: { email: 'bob@globex.test' } });
  const outbox = await api.request('GET', '/lab/outbox');
  const tokens = [...outbox.body.matchAll(/Token: (\d{6})/g)];
  return tokens.length ? tokens[0][1] : null;   // newest first in the page
}

module.exports = {
  gate: 'impact',
  meta: {
    id: 's4-reset-expiry',
    station: 's4',
    title: 'A reset token is accepted sixteen minutes after it was issued',
    endpoint: 'POST /reset/request, then POST /reset/confirm',
    input: 'the reset token',
    boundary: 'a reset token has an expiry, and the server reads it',
    impact: 'a reset link read once from a mailbox still changes the password after the owner has used it and moved on',
    fix: 'compare reset_expires_at with the clock and clear the token when it is spent',
    class: 'Broken authentication',
    cwe: 'CWE-640 Weak Password Recovery Mechanism',
    owasp: 'A07:2021 Identification and Authentication Failures',
    cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N',
    residual: 'the attempt limit is still missing; a six-digit token can be guessed at the endpoint',
    assumption: 'the expiry is stored with the token, so the only question is whether the verifier reads it',
    assumption_at: ASSUMED,
    steps: [
      '1. Request a reset for bob and read the token from /lab/outbox.',
      '2. Use the token at once: 200, the password changes.',
      '3. Request a second reset and keep that token for sixteen minutes.',
      '4. Use it: 200 on the vulnerable build, 400 on the fixed one.'
    ]
  },

  async control({ api }) {
    const token = await requestToken(api);
    return api.request('POST', '/reset/confirm', {
      body: { email: 'bob@globex.test', token, new_password: 'bob123' }
    });
  },

  async attack({ api, clock }) {
    const token = await requestToken(api);
    // Move the server's clock, not the token's age: the token is sixteen
    // minutes old to the code that checks it.
    clock.advance(AGE_MS);
    const res = await api.request('POST', '/reset/confirm', {
      body: { email: 'bob@globex.test', token, new_password: 'bob123' }
    });
    return {
      status: res.status,
      headers: res.headers,
      body: res.body,
      text: `token aged ${AGE_MS / 60000} minutes on the server clock: ${res.status}`
    };
  },

  controlOk(res) {
    return res.status === 200;
  },

  attackBlocked(res) {
    return res.status !== 200;
  }
};
