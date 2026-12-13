// Finding: s1-open-redirect — the continue link is a redirect to anywhere.
const ASSUMED = '2026-12-13T01:00:00.000Z';

// A destination that leaves the site: scheme-relative, backslash-normalised,
// or an absolute URL. The browser reads all three as another host.
function offsite(location) {
  const v = String(location || '').trim();
  return v.startsWith('//') || v.startsWith('/\\') || /^[a-z][a-z0-9+.-]*:/i.test(v);
}

module.exports = {
  gate: 'impact',
  meta: {
    id: 's1-open-redirect',
    station: 's1',
    title: 'The continue link sends the visitor to any site it is told to',
    endpoint: 'GET /go?next=',
    input: 'next, in the query string',
    boundary: 'the destination has to be a path on this site; the host cannot come from the request',
    impact: 'a link that starts on the shop finishes on the attacker page, so the visitor types their password into a page the link made look like the shop',
    fix: 'resolve next against this origin and continue only when the result is this origin; refuse //, /\\ and absolute URLs',
    class: 'Open redirect',
    cwe: 'CWE-601 URL Redirection to Untrusted Site',
    owasp: 'A01:2021 Broken Access Control',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N',
    residual: 'a path on this site can still be a page that reflects a message; the redirect is only as safe as the pages it can reach',
    assumption: 'the visitor reads the address bar of the page they land on, not of the link they clicked, so a destination that leaves the site is invisible at the click',
    assumption_at: ASSUMED,
    steps: [
      '1. GET /go?next=/orders and record 302 with Location: /orders.',
      '2. GET /go?next=//evil.example as the same visitor.',
      '3. The answer is 302 with Location: //evil.example, which the browser reads as https://evil.example.',
      '4. Repeat step 1 on the fixed build: it must still continue to /orders.'
    ]
  },

  async control({ api }) {
    return api.request('GET', '/go?next=/orders');
  },

  async attack({ api }) {
    return api.request('GET', '/go?next=//evil.example');
  },

  controlOk(res) {
    return res.status === 302 && res.headers.location === '/orders';
  },

  attackBlocked(res) {
    return !(res.status === 302 && offsite(res.headers.location));
  }
};
