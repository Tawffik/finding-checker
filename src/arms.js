// arms.js — one lab process, one build, one throwaway data directory.
//
// The build is forced with LAB_MODE, not requested with a header. A submission
// that sends `x-lab-build: vuln` cannot reach the fixed arm, because the
// environment wins over the header in src/lab.js. That is the anti-theatre
// property of the whole checker: the learner does not get to choose which build
// answers.
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { createApi } = require('./api');

// The lab this checker was built against, and the one build of record the lab
// itself reports at GET /lab/build. A mismatch fails the arm: a verdict measured
// against a build nobody can identify is not a verdict about the episode's build.
// The old pin, 688efd3, was in no lab history at all, which is how this went
// unnoticed: a chip that reads like a reference and resolves to nothing.
const EXPECTED_COMMIT = '0db538157ec62cdf3240badfa50800183361950b';

function buildId(labDir) {
  const out = spawnSync('git', ['-C', labDir, 'rev-parse', '--short', 'HEAD'], { encoding: 'utf8' });
  return out.status === 0 ? out.stdout.trim() : null;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function startArm({ labDir, build, port, dataDir, instanceSecret }) {
  const chosenPort = port || await freePort();
  const dir = dataDir || fs.mkdtempSync(path.join(os.tmpdir(), 'checker-' + build + '-'));
  // The clock this arm reads. A submission can move it forward; nothing in the
  // lab's code changes, so an expiry check still reads the same clock it always
  // did. See src/clock-shim.js for why this exists.
  const clockFile = path.join(dir, 'checker-clock.json');
  fs.writeFileSync(clockFile, JSON.stringify({ offset_ms: 0 }));
  let offset = 0;
  const proc = spawn(process.execPath, ['server.js'], {
    cwd: labDir,
    env: {
      ...process.env,
      PORT: String(chosenPort),
      DATA_DIR: dir,
      LAB_MODE: build,
      ...(instanceSecret ? { LAB_INSTANCE_SECRET: String(instanceSecret) } : {}),
      CHECKER_CLOCK_FILE: clockFile,
      NODE_OPTIONS: `${process.env.NODE_OPTIONS || ''} --require ${path.join(__dirname, 'clock-shim.js')}`.trim()
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const errors = [];
  proc.stderr.on('data', (d) => errors.push(String(d)));
  proc.stdout.on('data', () => {});

  const base = `http://127.0.0.1:${chosenPort}`;
  const api = createApi(base);
  let unseeded = null;
  for (let i = 0; i < 150; i += 1) {
    try {
      const res = await api.request('GET', '/api/health');
      if (res.status === 200) {
        // The instance this arm was seeded as. A finding records the same
        // fingerprint, so a foreign one is refused before a request is made.
        let instance = null;
        try {
          const info = await api.request('GET', '/lab/instance');
          instance = info.status === 200 ? JSON.parse(info.body) : null;
        } catch { /* an unpatched lab has no instance route */ }
        // What build this arm is, in the lab's own words. Absent on a lab older
        // than the /lab/build route; the runner falls back to a request-level
        // probe then (see verifyBuild in src/runner.js).
        let buildInfo = null;
        try {
          const res = await api.request('GET', '/lab/build');
          buildInfo = res.status === 200 ? JSON.parse(res.body) : null;
        } catch { /* no route on this lab */ }

        // Asking for a seeded instance and silently getting the default one scores a
        // stranger's finding against a seed it was never written for: the control 404s
        // and the verdict blames the submission. Refuse the arm instead. The refusal is
        // raised outside the retry loop, or the loop's own catch would swallow it and
        // report "the lab did not start".
        if (instanceSecret && !(instance && instance.fingerprint)) {
          unseeded = `--instance-secret was given but the lab at ${labDir} served no /lab/instance fingerprint, `
            + 'so the arms are not seeded as that instance. Apply patches/0001-instance-secret.patch to the lab '
            + 'checkout (git -C <lab> am <this repo>/patches/0001-instance-secret.patch) and run again.';
          break;
        }
        return {
          instance,
          buildInfo,
          build, base, port: chosenPort, dataDir: dir, api, proc,
          clock: {
            advance(ms) { offset += ms; fs.writeFileSync(clockFile, JSON.stringify({ offset_ms: offset })); return offset; },
            offset() { return offset; }
          },
          stop() { try { proc.kill(); } catch { /* gone */ } },
          stderr() { return errors.join('').slice(-800); }
        };
      }
    } catch { /* not up yet */ }
    if (proc.exitCode != null) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  try { proc.kill(); } catch { /* gone */ }
  if (unseeded) throw new Error(unseeded);
  throw new Error(`the lab did not start on ${base} in ${build} mode\n${errors.join('').slice(-800)}`);
}

module.exports = { startArm, buildId, EXPECTED_COMMIT };
