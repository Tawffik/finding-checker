# The submission format

A finding is one JavaScript module that exports an object. It is the same shape
`findings/s5-bola-order-read.js` and `findings/s10-upload-class.js` already use
in the lab, plus two metadata fields the prose checks read.

```js
module.exports = {
  gate: 'impact',                 // or 'rejection'
  meta: {
    id: 's5-bola-order-read',
    station: 's5',
    title: '...',                 // one line
    endpoint: 'GET /api/orders/:id',
    input: 'the order id in the path',
    boundary: 'the check that should have been there',
    impact: '...',                // what the client loses, in their terms
    fix: '...',                   // the change, with its mechanism
    assumption: '...',            // what you believed before reading the code
    assumption_at: '2026-12-13T01:00:00.000Z',
    steps: ['1. ...', '2. ...', '3. ...', '4. ...'],
    // report copy, read by nothing: class, cwe, owasp, cvss, residual
  },
  control(ctx) { ... },           // must succeed on both builds
  attack(ctx) { ... },            // vuln: must succeed; fixed: must fail
  stillWorks(ctx) { ... },        // optional
  controlOk(res) { ... },
  attackBlocked(res) { ... },
  stillWorksOk(res) { ... }       // optional; default: 2xx
};
```

`ctx` is `{ api, cookies, build, dataDir, base, clock, ws }`. `api` has
`request`, `login` (it handles the MFA step) and `upload`; `ws` opens a
WebSocket; `clock.advance(ms)` moves the lab process's clock forward.

## The two gates

- **impact** — the attack must work on the vulnerable build and fail on the
  fixed one. Used where the finding has an impact on a client.
- **rejection** — the claim is a negative: the attack must fail on *both*
  builds, including the vulnerable one. Used where the finding is a boundary
  that holds, so nobody has to invent impact it does not have.

The build is forced by the runner, so a submission cannot choose which arm
answers it.

## The four prose checks, and every word they look for

They are deterministic: each reads a field or compares two values. No model, no
judgement, and nothing hidden. A submission that fails one of these has thin
metadata, not bad writing.

**1. steps_ordered.** `meta.steps` holds at least 4 strings. Each opens with its
own number, `"1. "` or `"1) "`, and the numbers must run 1, 2, 3, ... with no
gap and no repeat.

**2. impact_client.** `meta.impact` is at least 60 characters, under 240, and
names between one and three of these, as whole words (a trailing `s` is
allowed):

> order · address · balance · money · password · email · hash · session ·
> token · role · price · wallet · account · card

One is enough. Four is a list, not a statement, and is rejected.

**3. fix_named.** `meta.fix` is at least 40 characters and contains one of these
stems:

> bind · parameter · scope · escape · allowlist · resolve · require · compar ·
> clear · generat · check · read · serv · updat · reject · restrict · gate

Stems, so "serving" counts for `serv` and "compared" for `compar`.

**4. assumption_first.** `meta.assumption` is at least 40 characters, and
`meta.assumption_at` is a date strictly before the first request the runner
made. An assumption written after the answer was known is not an assumption.

`gate` is read by none of the four. Neither is `title`, `class`, `cwe`, `owasp`,
`cvss` or `residual`.
