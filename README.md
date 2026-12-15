# finding-checker

Replays a learner's submitted finding against the frozen security lab and
decides whether the claim runs: it must succeed on the vulnerable build and fail
on the fixed one. The answer is the learner's own claim, so recognising the
answer is not a way through.

The lab is a dependency, not part of this repository. The checker starts it,
never edits it.

```bash
git clone https://github.com/Tawffik/web-security-lab
```

## Run it

```bash
node check.js --lab ../lab/security-lab --station s5 \
              --submission fixtures/s5-bola-order-read.js
```

Exit 0 only when every gate passes, 1 when a gate fails, 2 when nothing could be
measured (a requested instance secret the lab cannot honour, a lab that did not
start). Exit 2 is not a verdict about the finding and should be retried: the
estate speaks one language, 0 pass, 1 failed, 2 could not measure, 3 refused.
`--json out.json` writes the full record;
`--naive` adds the "fix that fails" build as a third arm; `--instance-secret`
seeds the lab as one learner's instance (see below).

Requirements: Node 22.5 or newer, and a checkout of
[the lab](https://github.com/Tawffik/web-security-lab) beside this one. The
checker reads the lab's head itself and prints it with every verdict, so it
tells you which build answered instead of asking you to trust a hash in this
file. It also prints a `NOTE` when the head is not the commit it was written
against (`EXPECTED_COMMIT` in `src/arms.js`). The pin is `0db538157ec6`, the
build of record the lab reports at `GET /lab/build`, and the arm fails when the
lab reports anything else, or when the mode that answered is not the mode the arm
asked for. On a lab without that route the checker asks the app itself: s2's
`/checkout` answers with the build that served it, so the check works before the
lab change lands too. Nothing else; no install, no dependencies.

## What it does

For each arm it starts a lab process on a free port with a throwaway data
directory and `LAB_MODE` forced to that build. The build is forced in the
environment, not requested with a header, so a submission cannot choose which
arm answers it.

| gate | rule |
|---|---|
| control | must succeed on both arms. If it fails, the endpoint is broken and the attack proves nothing. |
| attack, `impact` | must succeed on the vulnerable build and fail on the fixed one. |
| attack, `rejection` | must fail on **both** builds: the claim is that the thing cannot be done. |
| stillWorks | optional; the rest of the app must keep working on both arms (default: 2xx). |
| build | the arm has to be the build it claims: the commit from `GET /lab/build` must match the pin and the mode must match the arm, or, on a lab without that route, the app's own `build` field from `/checkout` must match the arm. |
| evidence | optional; when the submission exports `evidence({control, attack})`, every item it returns must be `present` on the arm where the finding claims the bug is live. The lab's own pipeline already fails a run on a missing item (`scripts/patch-pipeline.js`); until 2026-12-15 this checker accepted the same module and never called it, so those claims went unchecked here. |
| four prose checks | see [SUBMISSION.md](SUBMISSION.md). |

There is one code path for all fourteen stations. A station's difference lives
in its submission module, never in a branch here.

Two details worth knowing, because they are where the verdict is won:

- **Read the value, not the status.** s2's naive build answers `201` with the
  client's price ignored, and s10's traversal answers `201` and writes nothing
  to disk. A checker that trusts status codes passes both lies.
- **The fixed arm is the only arm where the attack must fail.** On the naive
  arm the episode's own attack has to walk past the patch, or the patch is not
  the one the episode shows.

## The clock, stated plainly

Two claims need a timestamp to be old: s4's reset token (15 minutes) and s13's
`exp` (15 minutes). Instead of sleeping, the runner starts the lab with a small
preload (`src/clock-shim.js`) and a file holding an offset. A submission calls
`ctx.clock.advance(ms)`, and the lab process's `Date.now()` moves forward.

Nothing in the lab changes and no verdict is faked: the code path that decides
whether a timestamp is old enough is the same one a real wait would take, and
the token really is sixteen minutes old by the verifier's own clock. It is done
this way because a 32-minute run does not survive the command limit where the
checker is exercised. Real-time confirmation of both expiry claims is a release
checklist item: one run that actually waits, done outside that limit.

## Per-learner instances

The lab seed used to be identical everywhere, so a friend's finding replayed
exactly. `patches/0001-instance-secret.patch` adds `src/instance.js`: with
`LAB_INSTANCE_SECRET` set, the seeded tenant, user, product and order ids are
derived from it, keeping every relationship. It applies to a lab checkout and
changes no station behaviour. To run seeded, apply
`patches/0001-instance-secret.patch` to your lab checkout; the patch lives here
and not in the lab, because the lab is the build the episodes quote and it
should not move again.

The lab's own suite runs 146/146 on the default path (measured 2026-12-15 against lab `0db5381`) and fails on a seeded one,
by design: its assertions name order 1001 and 2001, which is exactly what the
secret moves. The suite proves the default seed; the checker is what proves a
claim about a seeded instance.

The patch was written against an older `server.js` and stopped applying when the
lab gained the `LAB_HOST` line: `git apply --check` refused it at `server.js:15`
while `--instance-secret` silently ran the arms unseeded, and the seeded fixture
then failed with "the control does not pass" as if the submission were wrong.
On 2026-12-15 the patch was rebased onto lab `0db5381` and the checker now
refuses the arm, by name, when a requested secret cannot be honoured.

The lab then serves `GET /lab/instance` with a fingerprint (a hash, never the
secret). A submission records it in `meta.instance`. The checker compares it
before the first request and refuses a foreign finding by name instead of
scoring it:

```
s5 [vuln] -> FAIL: recorded against another instance (deadbeefdeadbeef),
                   this one is 6a04a95314053ecf
```

Run the checker with `--instance-secret <secret>` (or `CHECKER_INSTANCE_SECRET`)
to seed the arms as that learner.

## Layout

```
check.js               CLI: one submission in, one verdict out
SUBMISSION.md          the frozen format, the four checks, every word they read
src/runner.js          the one runner: arms, control, attack, regression, verdict
src/arms.js            one lab process per arm, forced build, throwaway data
src/api.js             the HTTP client a submission gets as ctx.api
src/ws.js              a WebSocket client, for station 11
src/prose.js           the four deterministic checks
src/clock-shim.js      the preload behind ctx.clock.advance
fixtures/              seventeen modules: fourteen stations, with a second
                       claim for s4 and s13, and one seeded-instance example
scripts/realtime-expiry.js  the release check that actually waits
patches/               the instance-secret patch series for the lab
```

## If the lab's own suite shows exactly six failures

The lab starts its third-party target on port 4100. If something already holds
that port, the six target checks fail and look like lab defects. Stop whatever
is listening there and run it again before debugging anything else.

## What it does not do

- It does not judge the finding's severity or whether it is worth reporting.
  That is the report's job, and the four prose checks only read fields.
- It does not prove script execution for s8. The stored markup is proved; a
  browser runs it. The submission's own metadata says so.
- It does not run the lab's own suite. `npm test` in the lab is what proves the
  lab; this proves a claim about it.
