// Finding: s2-client-price — the browser sends the price, and the server keeps it.
const ASSUMED = '2026-12-13T01:00:00.000Z';
const LAMP_CENTS = 12000;

module.exports = {
  gate: 'impact',
  meta: {
    id: 's2-client-price',
    station: 's2',
    title: 'Checkout takes the price from the request body',
    endpoint: 'POST /checkout',
    input: 'price_cents and quantity in the JSON body',
    boundary: 'the price is the catalog\'s and the quantity is the server\'s rule; neither can come from the client',
    impact: 'a buyer pays 2.00 for a 240.00 order and the shop ships it, because the order is recorded at the total the client chose',
    fix: 'read the price from products and multiply it by a quantity the server validates; ignore price_cents in the body',
    class: 'Client-side validation only',
    cwe: 'CWE-602 Client-Side Enforcement of Server-Side Security',
    owasp: 'A04:2021 Insecure Design',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',
    residual: 'the payment step must read the recorded total, not the request; the cap on quantity does not fix the price',
    assumption: 'the browser belongs to the attacker, so every value the form sends is a request the server has to check, not a fact it can use',
    assumption_at: ASSUMED,
    steps: [
      '1. Sign in as bob and POST /checkout {product_id:1, quantity:2, price_cents:12000}: 201, total_cents 24000.',
      '2. POST the same order with price_cents:100.',
      '3. The answer is 201 with total_cents 200: the server used the price from the body.',
      '4. Repeat step 1 on the fixed build: still 201 with total_cents 24000.'
    ]
  },

  async control({ api, cookies }) {
    return api.request('POST', '/checkout', {
      cookie: cookies.bob,
      body: { product_id: 1, quantity: 2, price_cents: LAMP_CENTS }
    });
  },

  async attack({ api, cookies }) {
    return api.request('POST', '/checkout', {
      cookie: cookies.bob,
      body: { product_id: 1, quantity: 2, price_cents: 100 }
    });
  },

  controlOk(res) {
    if (res.status !== 201) return false;
    try { return JSON.parse(res.body).total_cents === 2 * LAMP_CENTS; } catch { return false; }
  },

  attackBlocked(res) {
    if (res.status !== 201) return true;
    try { return JSON.parse(res.body).total_cents !== 200; } catch { return true; }
  }
};
