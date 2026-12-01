import assert from 'node:assert/strict';
import test from 'node:test';
import { heard } from '../src/radio.ts';

const b64 = (a) => Buffer.from(a).toString('base64');
const ap = (n, name, { round = 7, signal = 208, channel = 36, sec = 6, len } = {}) => { const t = [...Buffer.from(name)]; return b64([1, round, 2, 0, 0, 0, 0, n, signal, channel, sec, len ?? t.length, ...t]); };
const end = b64([2, 7, 2]);

test('routers are read, and the strongest is first', () => {
  assert.deepEqual(heard([ap(1, 'Home', { signal: 180 }), ap(2, '', { sec: 0, channel: 1 }), end], 7), [
    { ssid: '', bssid: '02:00:00:00:00:02', rssi: -48, channel: 1, security: 'Open' },
    { ssid: 'Home', bssid: '02:00:00:00:00:01', rssi: -76, channel: 36, security: 'WPA3' }]);
  assert.equal(heard([ap(1, 'x', { sec: 99, channel: 0, signal: 5 }), end], 7)[0].security, 'Other');
  assert.deepEqual(heard([end], 7), []);
});
test('a name is text and nothing else', () => {
  const name = (bytes) => heard([b64([1, 7, 2, 0, 0, 0, 0, 1, 208, 1, 3, bytes.length, ...bytes]), end], 7)[0].ssid;
  assert.equal(name([...Buffer.from('Café 日本 😀')]), 'Café 日本 😀');
  assert.equal(name([...Buffer.from('a‮b\u0000\nc​')]), 'abc');
  for (const bad of [[0x41, 0xff, 0x42], [0x41, 0xc0, 0x80, 0x42], [0x41, 0xed, 0xa0, 0x80, 0x42], [0x41, 0xf4, 0x90, 0x80, 0x80, 0x42], [0x41, 0x42, 0xe6, 0x97]]) assert.equal(name(bad), 'AB');
});
test('what is not from this scan, or not well formed, does not count', () => {
  for (const x of [ap(1, 'a', { round: 6 }), ap(1, 'abc', { len: 2 }), ap(1, 'abc', { len: 4 }), ap(1, 'x'.repeat(33)), b64([1, 7, 2]), '', '!!', b64([9, 7, 0])]) assert.deepEqual(heard([x, end], 7), []);
  assert.deepEqual(heard([end, ap(1, 'late')], 7), []);
  assert.throws(() => heard([], 7), /said nothing/);
  assert.throws(() => heard([b64([3, 7, 4])], 7), /could not scan/);
  assert.throws(() => heard([b64([2, 6, 0])], 7), /said nothing/);
});
test('any bytes are survived', () => {
  for (let i = 0; i < 20000; i++) {
    const a = Array.from({ length: Math.random() * 50 }, () => Math.floor(Math.random() * 256)); if (a.length > 1) { a[0] = 1 + (i % 3); a[1] = 7; } if (a.length > 12 && i % 2) a[11] = a.length - 12;
    try { for (const r of heard([b64(a), end], 7)) assert.ok(r.ssid.length <= 32 && !/[\p{Cc}\p{Cf}]/u.test(r.ssid)); } catch (e) { assert.match(e.message, /could not scan|said nothing/); }
  }
});
