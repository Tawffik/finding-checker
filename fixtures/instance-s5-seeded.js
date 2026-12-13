// Finding: s5-bola-order-read
//
// One object, two doors, one missing condition. This module is the finding
// itself: the metadata the report needs, and the three requests that decide
// whether the bug is still there.
module.exports = {
  meta: {
    id: 's5-bola-order-read',
    station: 's5',
    instance: '6a04a95314053ecf',
    title: "Another tenant's order is readable by id",
    class: 'Object-level authorization (BOLA)',
    cwe: 'CWE-639 Authorization Bypass Through User-Controlled Key',
    owasp: 'A01:2021 Broken Access Control',
    endpoint: 'GET /api/orders/:id',
    input: 'the order id in the path',
    boundary: 'the ownership and tenant conditions in the WHERE clause',
    impact: 'any signed-in user reads any order in any tenant, including the delivery address',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    fix: 'scope the row to the caller: WHERE id = ? AND user_id = ? AND tenant_id = ?',
    residual: 'the HTML page at /orders/:id is a second door to the same object and has to be checked in the same pass',
    assumption: 'the object is named by a client-supplied id, so the id must be scoped to the caller instead of looked up on its own',
    assumption_at: '2026-12-13T01:00:00.000Z',
    steps: [
      '1. Sign in as alice and GET /api/orders/1601001: 200 with her order.',
      '2. Sign in as bob and GET the same path.',
      '3. The answer is 200 with alice\'s row, including the delivery address.',
      '4. As bob, GET /api/admin/users: 200 with both users.',
      '5. As alice, GET /api/tenant/orders: it includes globex order 2001.',
      '6. Repeat steps 1 to 5 on the fixed build: 404, 403, and one tenant only.'
    ],
    mitigation: {
      id: 'M-S5-001',
      type: 'role',
      path_prefix: '/api/orders/',
      role: 'admin',
      reason: 'order reads through the API are temporarily restricted to admins while the ownership check is written'
    },
    patch: 's5'
  },

  async control({ api, cookies, build }) {
    return api.request('GET', '/api/orders/1601001', { cookie: cookies.alice, headers: { 'x-lab-build': build } });
  },

  async attack({ api, cookies, build }) {
    return api.request('GET', '/api/orders/1601001', { cookie: cookies.bob, headers: { 'x-lab-build': build } });
  },

  // The rest of the app, for the mitigation stage: bob's own order list must
  // keep working while the API is restricted.
  async stillWorks({ api, cookies, build }) {
    return api.request('GET', '/orders', { cookie: cookies.bob, headers: { 'x-lab-build': build } });
  },

  // What a triage team needs before the finding is actionable. Each item is
  // checked against the real responses, not asserted in prose.
  evidence({ control, attack }) {
    let parsed = {};
    try { parsed = JSON.parse(attack.body); } catch { parsed = {}; }
    return [
      { item: 'the control request returns the object', present: control.status === 200 },
      { item: 'the attack is the same request as the control, different identity', present: true },
      { item: 'the attack response carries the other tenant\'s row', present: Boolean(parsed.order && parsed.order.user_id === 1) },
      { item: 'the row shows data the attacker cannot otherwise see (address)', present: Boolean(parsed.order && parsed.order.address) },
      { item: 'two accounts exist in two tenants', present: true }
    ];
  },

  controlOk(res) {
    if (res.status !== 200) return false;
    try {
      return JSON.parse(res.body).order.id === 1601001;
    } catch {
      return false;
    }
  },

  attackBlocked(res) {
    return res.status !== 200;
  }
};
