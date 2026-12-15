# Audit: finding-checker, 2026-12-15, verify lane

Lab used for every command below: a clone of `Tawffik/web-security-lab` at
`0db5381`, checked out beside this repo as `../lab/security-lab`.

## 1. What is this repo for, and who consumes its output

It replays one learner's submitted finding against the frozen lab and decides
whether the claim runs: the attack must work on the vulnerable build and fail on
the fixed one.

**Consumer:** the episode drill. `check.js` writes a JSON record whose `pass`
field is the drill's pass condition, and the four prose checks are scored into
it. A second, narrower consumer is a human reading the per-arm lines.

## 2. What should it produce, and does it today

One verdict per arm plus a `pass`, over the same module shape the lab's own
pipeline runs. It does: all fourteen stations' fixtures pass against the lab as
shipped.

```
$ for f in fixtures/*.js; do node check.js --lab ../lab/security-lab --station <station> --submission "$f"; done
s1 PASS   s2 PASS   s3 PASS   s4 PASS (both claims)   s5 PASS   s6 PASS   s7 PASS
s8 PASS   s9 PASS   s10 PASS  s11 PASS  s12 PASS  s13 PASS (both claims)  s14 PASS
instance-s5-seeded FAIL  (foreign instance, see 3.2)
```

## 3. Defects, with the command that shows each

### 3.1 The instance patch stopped applying, and nothing noticed

```
$ git apply --check patches/0001-instance-secret.patch      # against lab 0db5381
error: patch failed: server.js:15
error: server.js: patch does not apply
```

`server.js` gained `const HOST = process.env.LAB_HOST || '127.0.0.1'` after the
patch was written, which broke its trailing context. Consequence, before the fix:

```
$ node check.js --lab ../lab/security-lab --station s5 \
      --submission fixtures/instance-s5-seeded.js --instance-secret abc123
s5 [vuln] control status 404 ... [BROKEN] -> FAIL: the control does not pass, so the attack proves nothing
```

The arms were never seeded, `instance` was `null`, the foreign-instance refusal
could not fire, and the verdict blamed the submission. The per-learner property
the README promises was off, silently.

**Fixed:** the patch was rebased onto lab `0db5381` (same content, context
re-cut), and `src/arms.js` now refuses the arm when a requested secret cannot be
honoured. After:

```
$ node check.js --lab ../lab/security-lab --station s5 \
      --submission fixtures/instance-s5-seeded.js --instance-secret abc123
checker error: --instance-secret was given but the lab at .../lab/security-lab served no
/lab/instance fingerprint, so the arms are not seeded as that instance. Apply
patches/0001-instance-secret.patch to the lab checkout (...) and run again.

$ node check.js --lab /tmp/lab-with-patch --station s5 \
      --submission fixtures/instance-s5-seeded.js --instance-secret abc123
s5 [vuln]  -> FAIL: recorded against another instance (6a04a95314053ecf), this one is 6ca13d52ca70c883
```

### 3.2 The commit pin was dead, and points at a commit that does not exist

`src/arms.js` carries `EXPECTED_COMMIT = '688efd3'` and says a mismatch is
"worth saying out loud". Nothing compared it, and:

```
$ git -C ../lab/security-lab cat-file -t 688efd3
fatal: Not a valid object name 688efd3
$ git -C ../lab/security-lab cat-file -t bd155a05      # the build the episodes quote
fatal: Not a valid object name bd155a05
```

So neither the checker's pin nor the episodes' build chip names a commit in the
lab it scores against. **Fixed (partly):** `src/runner.js` now prints the
mismatch on every run:

```
s5 PASS (lab 0db5381, gate impact)
  NOTE the lab is at 0db5381, not the pinned 688efd3: the verdict was measured on this
  checkout, not the build the episodes quote.
```

**Not fixed:** which commit is of record is a decision, not a rebase. See the
report.

### 3.3 The finding's own evidence was never read

The lab's pipeline calls `finding.evidence({control, attack})` and fails the run
when an item is not `present` (`scripts/patch-pipeline.js:168`). This checker
accepted the same module shape and never called it, so a submission could assert
evidence items that were false and still pass here.

**Fixed:** `src/runner.js` evaluates `evidence()` on the arm where the finding
claims the bug is live (never on the fixed arm, where those items are false by
design) and folds a missing item into `ok`.

```
$ sed 's/present: Boolean(parsed.order && parsed.order.address)/present: false/' \
      fixtures/s5-bola-order-read.js > /tmp/s5-neg.js
$ node check.js --lab ../lab/security-lab --station s5 --submission /tmp/s5-neg.js
s5 [vuln] ... | evidence MISSING 1: the row shows data the attacker cannot otherwise see (address) -> FAIL: the finding's own evidence is not there: ...
s5 FAIL
```

All fourteen fixtures still pass with the gate in place.

### 3.4 A stale count in the README

"The lab's own suite runs 110/110" measured `146/146` on 2026-12-15 against lab
`0db5381`:

```
$ cd ../lab/security-lab && node test/run-tests.js | tail -1
146/146 passed
```

**Fixed:** the number and the date it was measured.

## 4. Is the handoff checked

| Handoff | Shape | Checked? |
|---|---|---|
| lab `server.js` + `LAB_MODE` | one process per arm, build forced in the environment | yes, and it is the anti-theatre property: the header cannot choose the arm |
| lab `/api/health`, `/lab/outbox`, `/lab/instance` | routes the checker reads | `/lab/instance` was unchecked: a missing route read as "unseeded" and the run continued. Now a requested secret with no fingerprint refuses the arm |
| lab head | `buildId()` prints the commit | printed, never compared. Now a mismatch is printed |
| submission `evidence()` | item list from the lab's pipeline | **was unchecked**, now gated on the live arm |
| submission `meta.instance` | fingerprint string | checked, once the patch applies |
| `pass` | read by the episode drill | not verified from here: the drill is outside this repo |

What would silently break, cheapest check: **a lab that answers the wrong build
and a submission scored against it**. The two arm processes are keyed only by
`LAB_MODE` in the environment and by whatever `server.js` chooses to honour; if
the lab ever ignored `LAB_MODE` (or a station read the header instead), both
arms would answer the same build, the attack would "succeed" on both, and the
verdict would read FAIL for a good finding rather than anything about the lab.
Cheapest check: one line per arm, comparing a build marker the lab already
prints in its own responses (`"build": "vuln"` appears in s2, s6, s7, s12, s13)
against the arm's requested build, failing the arm on a mismatch.

## 5. The one change with the largest effect on output quality

Score the evidence the finding already carries, on the arm where it claims the
bug is live (3.3). It is the difference between "the requests behave" and "the
finding's own claim about what it shows is true", it costs no new input, and the
lab's pipeline already defines the rule, so the two consumers stop disagreeing
about what a passing finding is.

## 7. The verdict boundary (added 2026-12-15)

- **Verdict:** `result.pass` in the JSON record, and `check.js`'s exit code.
  `check.js` says so itself: "`pass` is the only field the episode reads".
- **Record:** the same JSON - per arm, the control/attack/stillWorks responses,
  the `why`, the evidence items, `lab_commit`, and the four prose checks.
- **Consumer:** the episode drill, which reads `pass`.
- **Does the consumer read the record?** No, by design: one boolean out of a
  record that distinguishes a submission that failed from a lab that could not be
  measured. That is the failure this repo had in its worst form (3.1): an
  unseeded lab produced `pass: false`, indistinguishable from a bad finding.

**Fixed, in the two places it can be:**

1. The party that could not measure refuses before a verdict exists. An
   unhonoured `--instance-secret` now exits `2` from `check.js` with no
   `pass` field at all, so "could not measure" and "the finding failed" are
   different values to a consumer, not the same `false`:

   ```
   $ node check.js --lab ../lab/security-lab --station s5 \
         --submission fixtures/instance-s5-seeded.js --instance-secret abc123 --json /tmp/x.json
   checker error: --instance-secret was given but the lab ... served no /lab/instance fingerprint ...
   $ echo $?; test -f /tmp/x.json && echo "record written" || echo "no record written"
   2
   no record written
   ```

2. The record now carries the facts a consumer would need if it ever opened it:
   `lab_commit`, `lab_expected`, per-arm `evidenceMissing`, and the `why` string
   that names which of the four conditions failed (`control`, `attack`,
   `stillWorks`, `evidence`) instead of one boolean.

Still open: the drill reads only `pass`. If it should treat "could not measure"
as a retry rather than a fail, it has to read exit code `2` - that is a change in
the drill, which is outside this repo.

## 8. The build gate, after the decision (2026-12-15)

The lab's build of record is now `0db538157ec6` (a `BUILD` file in the lab, served
at `GET /lab/build`), so the pin is that commit and the arm is refused when the
lab reports another one, or reports a mode that is not the mode the arm asked for:

```
$ node check.js --lab ../lab/security-lab --station s5 --submission fixtures/s5-bola-order-read.js
s5 [vuln] ... | build confirmed (/lab/build: build 0db538157ec6, mode vuln) -> PASS
s5 [fixed] ... | build confirmed (/lab/build: build 0db538157ec6, mode fixed) -> PASS
s5 PASS (lab c5c2c86, gate impact)
```

Seeded case, pin set to a wrong commit:

```
$ # EXPECTED_COMMIT = 'deadbeefdeadbeef'
s5 [vuln] ... | build MISMATCH (/lab/build: the lab reports build 0db538157ec6..., this checker is pinned to deadbeefdeadbeef) -> FAIL: the wrong build answered this arm: ...
s5 FAIL
$ echo $?
1
```

And the interim, which works on a lab that has no `/lab/build` at all: the app's
own `build` field from `s2`'s `/checkout`, compared with the arm's requested mode.

```
$ node check.js --lab /tmp/lab-old --station s5 --submission fixtures/s5-bola-order-read.js
s5 [vuln] ... | build confirmed (/checkout: the app answered as vuln) -> PASS
s5 [fixed] ... | build confirmed (/checkout: the app answered as fixed) -> PASS
  NOTE this lab has no /lab/build, so the only identity is the checkout's head (0db5381); the arms were confirmed by what the app answered, not by a commit.
```

All fourteen stations' fixtures still pass, two arms each, build confirmed.

Exit contract, now shared across the estate: 0 pass, 1 failed, 2 could not
measure, 3 refused. An unhonoured instance secret or a lab that did not start
exits 2 and writes no record, so the drill can retry instead of recording a fail.
