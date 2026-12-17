// Builds docs/index.html: the hygiene planner (private/app.html, kept out of this public repo) gzip +
// AES-256-GCM encrypted behind the shared NMG team password (same scheme as PHMP / MSMS / Document Control).
// The loader hands the password to the page (window.__HYK), which signs in to Firebase with it: the
// register can only be read by the team login (Neil, 2026-12-18).
// Usage: node tools/build.js
const fs = require('fs'), path = require('path'), zlib = require('zlib'), crypto = require('crypto');
const ROOT = path.join(__dirname, '..');
const PW = fs.readFileSync(path.join(ROOT, 'private', 'team-code.txt'), 'utf8').trim();
const inner = fs.readFileSync(path.join(ROOT, 'private', 'app.html'), 'utf8');
if (!inner.includes('window.__HYK')) throw new Error('private/app.html does not sign in with the loader password');
const ITER = 310000, salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
const key = crypto.pbkdf2Sync(PW, salt, ITER, 32, 'sha256');
const c = crypto.createCipheriv('aes-256-gcm', key, iv);
const ct = Buffer.concat([c.update(zlib.gzipSync(Buffer.from(inner, 'utf8'), { level: 9 })), c.final(), c.getAuthTag()]);
const payload = { v: 1, it: ITER, s: salt.toString('base64'), i: iv.toString('base64'), d: ct.toString('base64') };
const loader = fs.readFileSync(path.join(__dirname, 'loader.html'), 'utf8').replace('/*PAYLOAD*/null', JSON.stringify(payload));
if (/Sampling|Noise|Dust|SRS lodgement/i.test(loader)) throw new Error('plaintext leaked into the public page');
fs.writeFileSync(path.join(ROOT, 'docs', 'index.html'), loader);
console.log('plain', inner.length, 'bytes; encrypted page', loader.length, 'bytes');
