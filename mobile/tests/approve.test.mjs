// npm test
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import test from 'node:test';
import { hmac, sha256 } from '../src/sha256.ts';
import { approve, readSecret } from '../src/approve.ts';

const hex = (b) => Buffer.from(b).toString('hex');
const EP = '11111111-2222-3333-4444-555555555555';

test('sha256 is the one of node, for every length around the block limits', () => {
  for (let n = 0; n < 400; n++) { const m = randomBytes(n); assert.equal(hex(sha256(m)), createHash('sha256').update(m).digest('hex'), String(n)); }
  assert.equal(hex(sha256(Buffer.from('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  for (const b of [0, 0xff]) { const m = Buffer.alloc(100000, b); assert.equal(hex(sha256(m)), createHash('sha256').update(m).digest('hex')); }
});
test('hmac too, for every key length', () => {
  for (let n = 0; n < 200; n++) { const k = randomBytes(n), m = randomBytes((n * 7) % 190); assert.equal(hex(hmac(k, m)), createHmac('sha256', k).update(m).digest('hex'), String(n)); }
});
test('the agent has this very example', () => {
  for (const s of ['AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT', 'aaaq-eaye-auda-ocaj-bifq-ydio-b4ib-ceqt', ' AAAQ EAYE AUDA OCAJ BIFQ YDIO B4IB CEQT\n']) {
    assert.equal(hex(readSecret(s)), '000102030405060708090a0b0c0d0e0f10111213');
    assert.equal(approve(s, EP, 'phone', 'restart', 'nginx', 1800000000000).proof, '14845a2c4c15d57cca58c2f291c1a5b15baea69eea262f2991e1452abac617bc');
  }
});
test('secrets read back', () => {
  const B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  for (let i = 0; i < 300; i++) {
    const b = randomBytes(20); let bits = ''; for (const x of b) bits += x.toString(2).padStart(8, '0');
    assert.equal(hex(readSecret(bits.match(/.{5}/g).map((x) => B[parseInt(x, 2)]).join(''))), hex(b));
  }
  for (const s of ['', 'AAAA', 'A'.repeat(31), 'A'.repeat(33), '1'.repeat(32), 'A'.repeat(31) + '=', 'ı'.repeat(32)]) assert.equal(readSecret(s), null, s);
});
test('nothing that could mean something else is approved', () => {
  const s = 'A'.repeat(32);
  for (const [e, w, a, t, at] of [[EP, 'phone', 'restart', 'a\nb', 1], [EP, 'a\nb', 'restart', 'x', 1], [EP, 'p', 'restart', 'ü', 1], ['x', 'p', 'restart', 'x', 1], [EP, 'p', 'restart', 'x', 1.5], [EP, 'p', 'restart', 'x', NaN]])
    assert.throws(() => approve(s, e, w, a, t, at));
  assert.throws(() => approve('no', EP, 'p', 'restart', 'x', 1));
});
