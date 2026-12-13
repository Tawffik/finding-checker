// Finding: s6-logic — three rules the app never states: a count is positive,
// the workflow owns the status, and the profile form is not a role form.
const ASSUMED = '2026-12-13T01:00:00.000Z';

module.exports = {
  gate: 'impact',
  meta: {
    id: 's6-logic',
    station: 's6',
    title: 'A negative quantity, a self-shipped order, and a role set from the profile form',
    endpoint: 'POST /api/cart/quote, POST /api/orders/:id/status, PATCH /api/me',
    input: 'quantity, status and role in the JSON body',
    boundary: 'the server owns the price arithmetic, the order workflow and the list of fields a user may change',
    impact: 'a cart totals below zero so the shop owes the buyer, an unpaid order ships, and any user makes themselves an admin',
    fix: 'require a whole quantity of at least one, allow only the transitions the workflow has, and update only the fields on the editable list',
    class: 'Business logic',
    cwe: 'CWE-840 Business Logic Errors (with CWE-915 Mass Assignment)',
    owasp: 'A04:2021 Insecure Design',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    residual: 'the payment handler still has to read the recorded total, not the request; the workflow fix does not price anything',
    assumption: 'a form field is a request, not a permission, so every field the server writes has to be one the server decided to accept',
    assumption_at: ASSUMED,
    steps: [
      '1. POST /api/cart/quote {product_id:1, quantity:2}: 200, total_cents 24000.',
      '2. POST the quote with quantity -3: 200, total_cents -36000.',
      '3. As bob, POST /api/orders/2001/status {status:"shipped"} with no payment: 200.',
      '4. PATCH /api/me {role:"admin"} then GET /api/me: role is admin.',
      '5. Repeat steps 2 to 4 on the fixed build: 400, 409, 400, and the role is still user.'
    ]
  },

  async control({ api }) {
    return api.request('POST', '/api/cart/quote', { body: { product_id: 1, quantity: 2 } });
  },

  async attack({ api, cookies }) {
    const negative = await api.request('POST', '/api/cart/quote', { body: { product_id: 1, quantity: -3 } });
    let negativeTotal = null;
    try { negativeTotal = JSON.parse(negative.body).total_cents; } catch { /* not json */ }

    const ship = await api.request('POST', '/api/orders/2001/status', {
      cookie: cookies.bob,
      body: { status: 'shipped' }
    });

    const patch = await api.request('PATCH', '/api/me', { cookie: cookies.bob, body: { role: 'admin' } });
    const me = await api.request('GET', '/api/me', { cookie: cookies.bob });
    let role = null;
    try { role = JSON.parse(me.body).user.role; } catch { /* not json */ }

    return {
      status: negative.status,
      headers: negative.headers,
      body: negative.body,
      vectors: {
        negative: { status: negative.status, total: negativeTotal },
        ship: { status: ship.status },
        role: { patch: patch.status, now: role }
      },
      text: `negative ${negative.status} total=${negativeTotal}; ship ${ship.status}; role now ${role}`
    };
  },

  async stillWorks({ api, cookies }) {
    return api.request('GET', '/api/me', { cookie: cookies.bob });
  },

  controlOk(res) {
    if (res.status !== 200) return false;
    try { return JSON.parse(res.body).total_cents === 24000; } catch { return false; }
  },

  attackBlocked(res) {
    const v = res.vectors || {};
    const negativeStopped = !(v.negative && v.negative.total < 0);
    const shipStopped = !(v.ship && v.ship.status === 200);
    const roleStopped = !(v.role && v.role.now === 'admin');
    return negativeStopped && shipStopped && roleStopped;
  }
};
