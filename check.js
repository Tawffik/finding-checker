#!/usr/bin/env node
// check.js — run one submitted finding against the frozen lab.
//
//   node check.js --lab ../lab/security-lab \
//                 --station s5 --submission fixtures/s5-bola-order-read.js
//
// Exit 0 only when both arms pass. The JSON result is the drill's pass
// condition: `pass` is the only field the episode reads.
const fs = require('node:fs');
const path = require('node:path');
const { runSubmission, lines, loadSubmission } = require('./src/runner');
const { runProse } = require('./src/prose');

function arg(name, fallback) {
  const at = process.argv.indexOf('--' + name);
  return at === -1 ? fallback : process.argv[at + 1];
}

async function main() {
  const labDir = path.resolve(String(arg('lab', process.env.LAB_DIR || '../lab/security-lab')));
  const submission = arg('submission');
  const station = arg('station');
  const jsonOut = arg('json', null);
  const naive = process.argv.includes('--naive');
  const instanceSecret = arg('instance-secret', process.env.CHECKER_INSTANCE_SECRET || null);

  if (!submission) {
    console.error('usage: node check.js --lab <security-lab> --station s5 --submission <file.js> [--json out.json]');
    process.exit(2);
  }
  if (!fs.existsSync(path.join(labDir, 'server.js'))) {
    console.error(`no lab at ${labDir} (expected server.js)`);
    process.exit(2);
  }

  let result;
  try {
    result = await runSubmission({ labDir, submission, station, naive, instanceSecret });
  } catch (err) {
    console.error('checker error: ' + (err && err.message ? err.message : err));
    process.exit(2);
  }

  // The four prose checks read the submission, not the lab. They are scored
  // after the arms so the assumption can be compared with a real request time.
  const mod = loadSubmission(submission);
  const firstRequestAt = result.arms.map((a) => a.started).sort()[0];
  const prose = runProse(mod, { firstRequestAt });
  result.prose = prose.checks;
  result.prose_ok = prose.ok;
  result.pass = result.pass && prose.ok;

  for (const line of lines(result)) console.log(line);
  for (const check of prose.checks) console.log(`  ${check.ok ? 'ok  ' : 'FAIL'} ${check.id}: ${check.why}`);
  if (jsonOut) fs.writeFileSync(path.resolve(jsonOut), JSON.stringify(result, null, 2) + '\n');
  process.exit(result.pass ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(2);
});
