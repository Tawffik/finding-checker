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

// The lab this checker was built against. Recorded, not enforced by a hash of
// the working tree: a dirty checkout is normal during an episode, but the
// episode chip quotes this commit, so a mismatch is worth saying out loud.
const EXPECTED_COMMIT = '688efd3';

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
        return {
          instance,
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
  throw new Error(`the lab did not start on ${base} in ${build} mode\n${errors.join('').slice(-800)}`);
}

module.exports = { startArm, buildId, EXPECTED_COMMIT };
