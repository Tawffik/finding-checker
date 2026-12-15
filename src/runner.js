// runner.js — ONE runner for every station.
//
// It knows nothing about stations. It knows a submission: a control, an attack,
// and two predicates. It runs them against the vulnerable build and against the
// fixed build, on separate processes and separate databases, and it decides.
//
//   control      must succeed on BOTH builds. A control that fails means the
//                endpoint is broken, and then the attack proves nothing.
//   attack       must succeed on the vulnerable build and must fail on the
//                fixed one. That is the finding.
//   stillWorks   optional: the rest of the app must keep working on both arms.
//
// If a station ever needs its own code path here, the submission shape is
// wrong. The station-specific part is data in the submission, never a branch.
const path = require('node:path');
const { startArm, buildId, EXPECTED_COMMIT } = require('./arms');
const ws = require('./ws');
const { summarise } = require('./api');

const ARMS = ['vuln', 'fixed'];

function loadSubmission(file) {
  const resolved = path.resolve(file);
  delete require.cache[resolved];
  const mod = require(resolved);
  for (const fn of ['control', 'attack', 'controlOk', 'attackBlocked']) {
    if (typeof mod[fn] !== 'function') throw new Error(`submission is missing ${fn}()`);
  }
  if (!mod.meta || !mod.meta.station) throw new Error('submission is missing meta.station');
  return mod;
}

// The default regression predicate. A submission that says nothing about its
// own "still works" request means "the request still succeeds".
function defaultStillWorksOk(res) {
  return Boolean(res) && res.status >= 200 && res.status < 300;
}

// Which build answered this arm, from the party that answered it. Two sources:
// GET /lab/build on a lab that has the route (commit, forced mode), and, on an
// older lab, the build field the app already puts in its own s2 response. A check
// that works before the lab change lands is worth more than the change.
async function verifyBuild(arm, build) {
  const info = arm.buildInfo;
  if (info && info.commit) {
    const pin = EXPECTED_COMMIT || '';
    const same = pin.startsWith(String(info.commit)) || String(info.commit).startsWith(pin);
    if (!same) {
      return { source: '/lab/build', ok: false, why: `the lab reports build ${info.commit}, this checker is pinned to ${pin}` };
    }
    if (info.mode !== build) {
      return { source: '/lab/build', ok: false, why: `this arm asked for ${build} and the lab reports mode ${info.mode}` };
    }
    return { source: '/lab/build', ok: true, why: `build ${String(info.commit).slice(0, 12)}, mode ${info.mode}` };
  }
  // No route: ask the app itself. s2's /checkout answers with the build that
  // served it, unauthenticated, and every arm has its own throwaway database.
  try {
    const res = await arm.api.request('POST', '/checkout', { body: { product_id: 1, quantity: 1, price_cents: 100 } });
    let echoed = null;
    try { echoed = JSON.parse(res.body).build || null; } catch { echoed = null; }
    if (!echoed) return { source: '/checkout', ok: false, why: `the app did not say which build answered (status ${res.status})` };
    if (echoed !== build) return { source: '/checkout', ok: false, why: `this arm asked for ${build} and the app answered as ${echoed}` };
    return { source: '/checkout', ok: true, why: `the app answered as ${echoed}` };
  } catch (err) {
    return { source: '/checkout', ok: false, why: 'the build probe threw: ' + (err && err.message ? err.message : String(err)) };
  }
}

async function runArm(mod, { labDir, build, gate, instanceSecret }) {
  const arm = await startArm({ labDir, build, instanceSecret });
  const started = new Date().toISOString();
  const record = { build, base: arm.base, started, control: null, attack: null, stillWorks: null };
  try {
    const cookies = {
      alice: await arm.api.login('alice@acme.test', 'alice123'),
      bob: await arm.api.login('bob@globex.test', 'bob123')
    };
    // A finding says which instance it was written against. If it names one and
    // this is a different one, the ids it uses do not exist here, and running it
    // would score a stranger's answer. Refuse it by name instead.
    const expected = mod.meta && mod.meta.instance;
    const actual = arm.instance && arm.instance.fingerprint;
    if (expected && actual && expected !== actual) {
      record.ok = false;
      record.why = `recorded against another instance (${expected}), this one is ${actual}`;
      record.foreign = true;
      return record;
    }
    record.instance = actual || null;

    const ctx = {
      api: arm.api,
      cookies,
      build,
      dataDir: arm.dataDir,
      base: arm.base,
      clock: arm.clock,
      ws: (opts = {}) => ws.connect({ port: arm.port, ...opts })
    };

    record.control = await mod.control(ctx);
    record.controlAt = new Date().toISOString();
    record.controlOk = Boolean(mod.controlOk(record.control));

    record.attack = await mod.attack(ctx);
    record.attackAt = new Date().toISOString();
    record.attackBlocked = Boolean(mod.attackBlocked(record.attack));

    // The lab's own pipeline calls evidence({control, attack}) and fails the run when
    // an item is not present (scripts/patch-pipeline.js). This checker accepted the same
    // module and never called it, so a finding's evidence claims went unchecked here.
    // It is read on the arm where the finding claims the bug is live: on the fixed arm
    // "the response carries the other tenant's row" is false by design.
    record.buildCheck = await verifyBuild(arm, build);

    if (typeof mod.evidence === 'function' && build !== 'fixed') {
      try {
        const items = mod.evidence({ control: record.control, attack: record.attack });
        record.evidence = Array.isArray(items) ? items : [];
        record.evidenceMissing = record.evidence.filter((i) => !i || !i.present).map((i) => (i && i.item) || 'an item with no name');
      } catch (err) {
        record.evidenceMissing = ['evidence() threw: ' + (err && err.message ? err.message : String(err))];
      }
    }

    if (typeof mod.stillWorks === 'function') {
      record.stillWorks = await mod.stillWorks(ctx);
      record.stillWorksOk = typeof mod.stillWorksOk === 'function'
        ? Boolean(mod.stillWorksOk(record.stillWorks))
        : defaultStillWorksOk(record.stillWorks);
    }

    // The decision. One code path, both arms.
    const controlHolds = record.controlOk;
    // The fixed build is the only arm where the attack must fail. vuln and
    // naive are both arms where it must still work (the naive build is the
    // "fix that fails", so the episode's own attack has to walk past it).
    // An impact claim has to be exploitable on the vulnerable build and stopped
    // on the fixed one. A rejection claim is the opposite: the learner says the
    // thing cannot be done, so it must be stopped on every arm, including the
    // vulnerable one. That is a branch on the gate, never on the station.
    const attackAsClaimed = gate === 'rejection'
      ? record.attackBlocked === true
      : (build === 'fixed' ? record.attackBlocked === true : record.attackBlocked === false);
    const regressionHolds = record.stillWorksOk === undefined ? true : record.stillWorksOk;
    const evidenceHolds = !record.evidenceMissing || record.evidenceMissing.length === 0;
    const buildHolds = Boolean(record.buildCheck && record.buildCheck.ok);
    record.ok = controlHolds && attackAsClaimed && regressionHolds && evidenceHolds && buildHolds;
    record.why = record.ok
      ? 'control holds, attack ' + (gate === 'rejection' ? 'cannot be made to work' : (build === 'fixed' ? 'is stopped' : 'succeeds')) + (record.stillWorksOk === undefined ? '' : ', still works')
      : [
          controlHolds ? null : 'the control does not pass, so the attack proves nothing',
          attackAsClaimed ? null : (gate === 'rejection' ? `the claimed exploit works on the ${build} build, so the rejection is false` : (build === 'fixed' ? 'the attack still succeeds on the fixed build' : `the attack does not succeed on the ${build} build`)),
          regressionHolds ? null : 'the rest of the app stopped working',
          evidenceHolds ? null : `the finding's own evidence is not there: ${record.evidenceMissing.join('; ')}`,
          buildHolds ? null : `the wrong build answered this arm: ${record.buildCheck ? record.buildCheck.why : 'no build check ran'}`
        ].filter(Boolean).join('; ');
  } catch (err) {
    record.ok = false;
    record.error = err && err.stack ? err.stack.split('\n').slice(0, 4).join('\n') : String(err);
    record.why = 'the arm threw: ' + (err && err.message ? err.message : String(err));
  } finally {
    arm.stop();
  }
  return record;
}

async function runSubmission({ labDir, submission, station, naive = false, instanceSecret = null }) {
  const mod = loadSubmission(submission);
  if (station && mod.meta.station !== station) {
    throw new Error(`submission says station ${mod.meta.station}, checker was asked for ${station}`);
  }
  const result = {
    station: mod.meta.station,
    submission: mod.meta.id || path.basename(String(submission)),
    gate: mod.gate || 'impact',
    lab_commit: buildId(labDir),
    lab_expected: EXPECTED_COMMIT,
    arms: []
  };
  // Two arms (three with the "fix that fails" build), one after the other,
  // each on its own process and its own data.
  for (const build of (naive ? ['vuln', 'naive', 'fixed'] : ARMS)) {
    result.arms.push(await runArm(mod, { labDir, build, gate: result.gate, instanceSecret }));
  }
  result.instance = (result.arms[0] && result.arms[0].instance) || null;
  result.pass = result.arms.every((a) => a.ok);
  return result;
}

function lines(result) {
  const out = [];
  for (const arm of result.arms) {
    const bits = [];
    if (arm.control) bits.push('control ' + summarise(arm.control) + (arm.controlOk ? ' [ok]' : ' [BROKEN]'));
    if (arm.attack) bits.push('attack ' + summarise(arm.attack) + (arm.attackBlocked ? ' [blocked]' : ' [succeeds]'));
    if (arm.stillWorks) bits.push('stillWorks ' + summarise(arm.stillWorks) + (arm.stillWorksOk ? ' [ok]' : ' [BROKEN]'));
    if (arm.evidenceMissing && arm.evidenceMissing.length) bits.push('evidence MISSING ' + arm.evidenceMissing.length + ': ' + arm.evidenceMissing.join('; '));
    if (arm.buildCheck) bits.push('build ' + (arm.buildCheck.ok ? 'confirmed' : 'MISMATCH') + ' (' + arm.buildCheck.source + ': ' + arm.buildCheck.why + ')');
    out.push(`${result.station} [${arm.build}] ${bits.join(' | ') || arm.error || ''} -> ${arm.ok ? 'PASS' : 'FAIL: ' + arm.why}`);
  }
  out.push(`${result.station} ${result.pass ? 'PASS' : 'FAIL'} (lab ${result.lab_commit || 'unknown'}, gate ${result.gate})`);
  // arms.js says a mismatch with the pinned commit is "worth saying out loud". This is
  // where it is said: the verdict stands, and the reader is told the build is not the one
  // the checker was written against.
  // Only when the lab could not name its own build: with /lab/build the arms have
  // already been refused on a mismatch, so the git head of the checkout is not the
  // identity that matters and saying it would be noise.
  const probed = result.arms.some((a) => a.buildCheck && a.buildCheck.source === '/checkout');
  if (probed && result.lab_expected) {
    out.push(`  NOTE this lab has no /lab/build, so the only identity is the checkout's head (${result.lab_commit}); the arms were confirmed by what the app answered, not by a commit.`);
  }
  return out;
}

module.exports = { runSubmission, loadSubmission, lines };
