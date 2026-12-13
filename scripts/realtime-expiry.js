// realtime-expiry.js — the release check that actually waits.
//
//   node scripts-realtime-expiry.js --phase 1     issue the tokens, stop
//   (wait sixteen minutes of real time)
//   node scripts-realtime-expiry.js --phase 2     restart the same data, use them
//
// Nothing is shimmed here: the token is issued at T, the process is restarted,
// and the request is made at T+16min against the same database. It needs two
// short commands and a real wait between them, which is why it is not part of
// the normal run.
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { createApi } = require('../src/api');

const LAB = path.resolve(process.argv.includes('--lab') ? process.argv[process.argv.indexOf('--lab') + 1] : '../lab/security-lab');
const STATE = path.join(__dirname, '..', '.realtime', 'state.json');
const JWT_SECRET = 'realtime-check-secret';

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => { const { port } = srv.address(); srv.close(() => resolve(port)); });
  });
}

async function start(build, dataDir) {
  const port = await freePort();
  const proc = spawn(process.execPath, ['server.js'], {
    cwd: LAB,
    env: { ...process.env, PORT: String(port), DATA_DIR: dataDir, LAB_MODE: build, JWT_SECRET },
    stdio: ['ignore', 'ignore', 'ignore']
  });
  const api = createApi(`http://127.0.0.1:${port}`);
  for (let i = 0; i < 150; i += 1) {
    try { if ((await api.request('GET', '/api/health')).status === 200) return { api, proc, port }; } catch { /* not up */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  proc.kill();
  throw new Error('lab did not start for ' + build);
}

async function phase1() {
  const state = [];
  for (const station of ['s4', 's13']) {
    for (const build of ['vuln', 'fixed']) {
      const dataDir = path.join(__dirname, '..', '.realtime', `${station}-${build}`);
      fs.rmSync(dataDir, { recursive: true, force: true });
      const { api, proc } = await start(build, dataDir);
      let token = null;
      if (station === 's4') {
        await api.request('POST', '/reset/request', { body: { email: 'bob@globex.test' } });
        const outbox = await api.request('GET', '/lab/outbox');
        const all = [...outbox.body.matchAll(/Token: (\d{6})/g)];
        token = all.length ? all[0][1] : null;
      } else {
        const res = await api.request('POST', '/api/token', { body: { email: 'bob@globex.test', password: 'bob123' } });
        token = JSON.parse(res.body).token;
      }
      proc.kill();
      state.push({ station, build, dataDir, token, issued_at: new Date().toISOString() });
      console.log(`issued ${station} ${build}: ${String(token).slice(0, 18)}...`);
    }
  }
  fs.writeFileSync(STATE, JSON.stringify(state, null, 2));
  console.log(`state written; now wait sixteen minutes of real time, then run --phase 2`);
}

async function phase2() {
  const state = JSON.parse(fs.readFileSync(STATE, 'utf8'));
  const results = [];
  for (const entry of state) {
    const { api, proc } = await start(entry.build, entry.dataDir);
    let status = null;
    if (entry.station === 's4') {
      const res = await api.request('POST', '/reset/confirm', {
        body: { email: 'bob@globex.test', token: entry.token, new_password: 'bob123' }
      });
      status = res.status;
    } else {
      const res = await api.request('GET', '/api/whoami', { headers: { authorization: 'Bearer ' + entry.token } });
      status = res.status;
    }
    proc.kill();
    const waited = Math.round((Date.now() - Date.parse(entry.issued_at)) / 1000);
    results.push({ ...entry, status, waited_seconds: waited });
    console.log(`${entry.station} ${entry.build}: ${status} after ${waited}s of real time`);
  }
  fs.writeFileSync(path.join(__dirname, '..', '.realtime', 'result.json'), JSON.stringify(results, null, 2));
}

const phase = process.argv.includes('--phase') ? process.argv[process.argv.indexOf('--phase') + 1] : null;
(phase === '1' ? phase1() : phase === '2' ? phase2() : Promise.reject(new Error('--phase 1 or 2'))).catch((err) => {
  console.error(err.message);
  process.exit(1);
});
