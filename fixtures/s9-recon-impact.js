// Finding: s9-recon-impact — robots.txt publishes the private paths, and the
// path it publishes serves the user table.
//
// Impact, not rejection: the attack has to work on the vulnerable build.
const ASSUMED = '2026-12-13T01:00:00.000Z';

module.exports = {
  gate: 'impact',
  meta: {
    id: 's9-recon-impact',
    station: 's9',
    title: 'robots.txt names /backup.sql, and /backup.sql hands out the user table',
    endpoint: 'GET /robots.txt, GET /backup.sql',
    input: 'nothing: the app volunteers the map and then the file',
    boundary: 'a backup file must not be in the web root, and a path list is not access control',
    impact: 'any stranger downloads every user row with its password hash and role, which is the material an offline crack turns into passwords',
    fix: 'stop serving the file (and stop publishing the list); the paths still have to defend themselves',
    class: 'Information disclosure with credential exposure',
    cwe: 'CWE-538 File and Directory Information Exposure',
    owasp: 'A05:2021 Security Misconfiguration',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    residual: 'the stack version and the error pages are the same gift with less detail; removing the file does not remove them',
    assumption: 'a backup in the web root is data, not recon: the map only tells you where to look, the file is what leaks',
    assumption_at: ASSUMED,
    steps: [
      '1. GET /robots.txt: 200, and it names /backup.sql.',
      '2. GET /backup.sql with no session: 200, a SQL dump with scrypt$ hashes in it.',
      '3. GET /files?name=welcome.txt: 200, the file feature itself still works.',
      '4. Repeat step 2 on the fixed build: 404.'
    ]
  },

  // The recon surface answers on both arms; what it says differs, and that
  // difference is recorded as evidence rather than required of the control.
  async control({ api }) {
    return api.request('GET', '/robots.txt');
  },

  async attack({ api }) {
    const robots = await api.request('GET', '/robots.txt');
    const backup = await api.request('GET', '/backup.sql');
    const leaked = String(backup.body).includes('scrypt$');
    return {
      status: backup.status,
      headers: backup.headers,
      body: backup.body,
      vectors: {
        map: { status: robots.status, names_backup: String(robots.body).includes('/backup.sql') },
        backup: { status: backup.status, leaked }
      },
      text: `robots names /backup.sql=${String(robots.body).includes('/backup.sql')}; backup ${backup.status} hashes=${leaked}`
    };
  },

  async stillWorks({ api }) {
    return api.request('GET', '/files?name=welcome.txt');
  },

  controlOk(res) {
    return res.status === 200 && String(res.body).includes('User-agent');
  },

  attackBlocked(res) {
    const v = res.vectors || {};
    return !(v.backup && v.backup.leaked);
  }
};
