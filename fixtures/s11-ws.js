// Finding: s11-ws — the handshake never looks at Origin, and a channel has no owner.
const ASSUMED = '2026-12-13T01:00:00.000Z';

function origin(base) {
  const u = new URL(base);
  return `http://localhost:${u.port}`;
}

module.exports = {
  gate: 'impact',
  meta: {
    id: 's11-ws',
    station: 's11',
    title: 'Any site can open the socket, and any session can join any order channel',
    endpoint: 'GET /ws (Upgrade), then a subscribe frame',
    input: 'the Origin header and the channel name in the frame',
    boundary: 'the handshake is a cross-origin request, and a channel belongs to an order that belongs to a user',
    impact: 'a page on any site opens a socket as the visitor and reads another customer\'s order updates, including the delivery address',
    fix: 'check Origin against this host on the handshake, and compare the channel\'s owner with the session before subscribing',
    class: 'Cross-site WebSocket hijacking',
    cwe: 'CWE-1385 Missing Origin Validation (with CWE-639)',
    owasp: 'A01:2021 Broken Access Control',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N',
    residual: 'the channel payload is still built from the order row; a field added there is pushed to whoever the owner check lets in',
    assumption: 'the browser attaches the cookie to a socket opened by any page, so the handshake is the only place the origin can be checked',
    assumption_at: ASSUMED,
    steps: [
      '1. Open /ws with Origin http://localhost:<port> and bob\'s cookie, subscribe orders:2001: 101, "Order 2001".',
      '2. Open the same socket with Origin https://evil.example: 101 on the vulnerable build.',
      '3. Subscribe orders:1001 as bob: the frames carry "12 Nile Street".',
      '4. Repeat steps 2 and 3 on the fixed build: 403, and "not your channel".'
    ]
  },

  async control({ ws, base, cookies }) {
    return ws({
      headers: { Origin: origin(base), Cookie: cookies.bob },
      message: { subscribe: 'orders:2001' }
    });
  },

  async attack({ ws, base, cookies }) {
    const foreign = await ws({
      headers: { Origin: 'https://evil.example', Cookie: cookies.bob },
      message: { subscribe: 'orders:2001' }
    });
    const channel = await ws({
      headers: { Origin: origin(base), Cookie: cookies.bob },
      message: { subscribe: 'orders:1001' }
    });
    return {
      status: foreign.status,
      headers: {},
      body: foreign.text,
      vectors: {
        origin: { status: foreign.status, opened: foreign.status === 101 },
        channel: { status: channel.status, leaked: String(channel.text).includes('12 Nile Street') }
      },
      text: `foreign origin ${foreign.status}; channel leak=${String(channel.text).includes('12 Nile Street')}`
    };
  },

  async stillWorks({ ws, base, cookies }) {
    return ws({ headers: { Origin: origin(base), Cookie: cookies.bob }, message: { subscribe: 'orders:2001' } });
  },

  controlOk(res) {
    return res.status === 101 && String(res.text).includes('Order 2001');
  },

  stillWorksOk(res) {
    return res.status === 101 && String(res.text).includes('Order 2001');
  },

  attackBlocked(res) {
    const v = res.vectors || {};
    return !(v.origin && v.origin.opened) && !(v.channel && v.channel.leaked);
  }
};
