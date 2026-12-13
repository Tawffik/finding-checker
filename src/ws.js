// ws.js — the smallest WebSocket client that can prove a point.
//
// One handshake by hand, one masked text frame, then whatever the server pushes
// for a moment. This is what a browser does, and it is what station 11's proof
// needs. It is the checker's own copy: the lab's test client is not a dependency.
const http = require('node:http');
const crypto = require('node:crypto');

function encodeMasked(text) {
  const data = Buffer.from(text);
  const mask = crypto.randomBytes(4);
  const header = data.length < 126
    ? Buffer.from([0x81, 0x80 | data.length])
    : (() => { const h = Buffer.alloc(4); h[0] = 0x81; h[1] = 0x80 | 126; h.writeUInt16BE(data.length, 2); return h; })();
  const masked = Buffer.from(data);
  for (let i = 0; i < masked.length; i += 1) masked[i] ^= mask[i % 4];
  return Buffer.concat([header, mask, masked]);
}

function decodeAll(buffer) {
  const frames = [];
  let at = 0;
  while (at + 2 <= buffer.length) {
    const opcode = buffer[at] & 0x0f;
    let length = buffer[at + 1] & 0x7f;
    let offset = at + 2;
    if (length === 126) { if (offset + 2 > buffer.length) break; length = buffer.readUInt16BE(offset); offset += 2; }
    else if (length === 127) { if (offset + 8 > buffer.length) break; length = Number(buffer.readBigUInt64BE(offset)); offset += 8; }
    if (offset + length > buffer.length) break;
    frames.push({ opcode, text: buffer.subarray(offset, offset + length).toString('utf8') });
    at = offset + length;
  }
  return frames;
}

function connect({ port, headers = {}, message, waitMs = 300 }) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: '/ws',
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Version': '13',
        'Sec-WebSocket-Key': key,
        ...headers
      }
    });
    req.on('upgrade', (res, socket) => {
      const frames = [];
      let buffer = Buffer.alloc(0);
      if (message) socket.write(encodeMasked(JSON.stringify(message)));
      socket.on('data', (chunk) => {
        buffer = Buffer.concat([buffer, chunk]);
        frames.push(...decodeAll(buffer));
        buffer = Buffer.alloc(0);
      });
      setTimeout(() => {
        socket.destroy();
        resolve({ status: res.statusCode, frames, text: frames.map((f) => f.text).join('\n') });
      }, waitMs);
    });
    req.on('response', (res) => { res.resume(); resolve({ status: res.statusCode, frames: [], text: '' }); });
    req.on('error', reject);
    req.end();
  });
}

module.exports = { connect };
