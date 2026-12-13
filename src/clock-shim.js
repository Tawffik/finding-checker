// clock-shim.js — loaded into the lab process with --require.
//
// It moves Date.now by whatever the checker last wrote to CHECKER_CLOCK_FILE.
// The lab's code is untouched: a token issued before the move is genuinely
// older by the server's own clock, which is the only thing an expiry check
// reads. The alternative is a sixteen-minute wall-clock wait per arm, and this
// runtime kills any command after two minutes.
//
// The offset is read on every call, not cached: the request that follows an
// advance is often the one that has to see it.
const fs = require('node:fs');

const file = process.env.CHECKER_CLOCK_FILE;
if (file) {
  const realNow = Date.now.bind(Date);
  Date.now = function now() {
    let offset = 0;
    try { offset = Number(JSON.parse(fs.readFileSync(file, 'utf8')).offset_ms) || 0; } catch { /* no offset yet */ }
    return realNow() + offset;
  };
}
