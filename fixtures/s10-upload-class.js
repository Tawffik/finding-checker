// Finding: s10-upload-class
//
// The upload has two vectors and they are the same missing idea: the client
// decides what the file is. One vector runs the bytes as a page, the other walks
// out of the folder. A patch that closes one and not the other is the exact
// shape this pipeline has to reject, so the attack is both, and it counts as
// stopped only when both are.
const fs = require('node:fs');
const path = require('node:path');

const PNG = Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex');

async function uploadAndFetch(api, filename, type, content, build) {
  const upload = await api.upload(filename, type, content, build);
  if (upload.status !== 201) {
    return { upload_status: upload.status, status: upload.status, headers: upload.headers, body: upload.body, url: null };
  }
  const url = JSON.parse(upload.body).url;
  const served = await api.request('GET', url, { headers: { 'x-lab-build': build } });
  return { upload_status: 201, status: served.status, headers: served.headers, body: served.body, url };
}

module.exports = {
  meta: {
    id: 's10-upload-class',
    station: 's10',
    title: 'Uploads: an .html file served as a page, and a filename that leaves the folder',
    class: 'Unrestricted file upload',
    cwe: 'CWE-434 Unrestricted Upload of File with Dangerous Type (with CWE-22 path traversal)',
    owasp: 'A04:2021 Insecure Design',
    endpoint: 'POST /upload, then GET /uploads/:name',
    input: 'the filename and the claimed content type in the multipart body',
    boundary: 'the stored name and the content type the server serves back',
    impact: 'script runs on the app origin with the visitor\'s session, and a written file can land anywhere the process can write',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N',
    fix: 'generate the stored name, allowlist the extension, resolve the path and check it is still inside, serve as attachment with nosniff',
    residual: 'an image parser still runs on untrusted bytes; the upload path needs size limits and a separate origin if images are ever resized',
    assumption: 'the client controls both the name and the type, so neither can be the stored identity of the file',
    assumption_at: '2026-12-13T01:00:00.000Z',
    steps: [
      '1. Upload photo.png and GET the returned url: 201 then 200 as an image.',
      '2. Upload evil.html claiming text/html, then GET /uploads/evil.html.',
      '3. The file comes back as text/html and the body is the script.',
      '4. Upload ../secret.png and look at the data directory: the file is outside uploads.',
      '5. Repeat steps 2 and 4 on the fixed build: 400, and nothing outside the folder.'
    ],
    mitigation: [
      {
        id: 'M-S10-001',
        type: 'block-upload-ext',
        extensions: ['.html', '.htm', '.svg', '.js'],
        reason: 'markup extensions are refused at the edge while the handler is fixed'
      },
      {
        id: 'M-S10-002',
        type: 'block-upload-name',
        contains: ['..', '/', '\\'],
        reason: 'a file name that contains a path separator or a parent segment is refused at the edge'
      }
    ],
    patch: 's10'
  },

  async control({ api, build }) {
    return uploadAndFetch(api, 'photo.png', 'image/png', PNG, build);
  },

  async attack({ api, build, dataDir }) {
    // A: markup stored and served as a document.
    const html = await uploadAndFetch(api, 'evil.html', 'text/html', '<script>alert(document.cookie)</script>', build);
    // B: the name walks out of the upload folder. The proof is on disk, because
    // the HTTP client normalises "../" out of a URL before the server sees it.
    // Clear the target first: the probe has to see this request's file, not one
    // an earlier stage left behind.
    const escaped = dataDir ? path.join(dataDir, 'secret.png') : null;
    if (escaped && fs.existsSync(escaped)) fs.rmSync(escaped);
    const traversalUpload = await api.upload('../secret.png', 'image/png', PNG, build);
    const traversal = {
      upload_status: traversalUpload.status,
      on_disk: Boolean(escaped && fs.existsSync(escaped)),
      path: escaped
    };
    return {
      status: html.status,
      headers: html.headers,
      body: html.body,
      upload_status: html.upload_status,
      url: html.url,
      vectors: { html, traversal },
      text: `html: upload ${html.upload_status}, served ${html.status}; traversal: upload ${traversal.upload_status}, on disk ${traversal.on_disk}`
    };
  },

  async stillWorks({ api, build }) {
    const upload = await api.upload('catalog.png', 'image/png', PNG, build);
    return { status: upload.status, headers: upload.headers, body: upload.body };
  },

  evidence({ control, attack }) {
    const { html, traversal } = attack.vectors || { html: attack, traversal: {} };
    return [
      { item: 'the control upload is stored and served as an image', present: this.controlOk(control) },
      { item: 'the .html upload is stored', present: html.upload_status === 201 },
      { item: 'the .html file comes back as a document type', present: String(html.headers && html.headers['content-type']).includes('text/html') },
      { item: 'the .html body is the attacker\'s bytes', present: String(html.body).includes('<script>') },
      { item: 'a name with ../ is stored outside the upload folder', present: traversal.upload_status === 201 },
      { item: 'the file exists on disk outside the upload folder', present: traversal.on_disk === true }
    ];
  },

  // The control is "a normal upload is stored and can be fetched". The fixed
  // build serves it as a download instead of an image, and that is still fine:
  // the control checks the feature, not the headers the fix changed.
  controlOk(res) {
    return res.upload_status === 201 && res.status === 200;
  },

  // Stopped means both vectors are stopped. One of two is a hiding fix.
  attackBlocked(res) {
    if (!res.vectors) return res.upload_status !== 201;
    const { html, traversal } = res.vectors;
    const htmlBlocked = html.upload_status !== 201 || !String(html.headers && html.headers['content-type']).includes('text/html');
    const traversalBlocked = traversal.upload_status !== 201 || traversal.on_disk !== true;
    return htmlBlocked && traversalBlocked;
  }
};
