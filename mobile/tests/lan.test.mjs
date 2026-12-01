import test from 'node:test';
import assert from 'node:assert/strict';
import { byAddress, grouped, parseNear, report, sum } from '../src/lan.ts';

test('reads scan results in several shapes, strongest first, one line per router', () => {
  const n = parseNear('SSID,BSSID,RSSI,Channel,Time\nHome Net,AA:BB:CC:00:11:22,-48,36,12:01:02\nHome Net,aa:bb:cc:00:11:22,-70,36,12:01:09\n"Cafe, 2nd floor" 0:1:2:3:4:5 -80dBm 11\n,de:ad:be:ef:00:01,-60,6\nnonsense\n');
  assert.deepEqual(n.map((x) => [x.ssid, x.bssid, x.rssi, x.channel]), [['Home Net', 'aa:bb:cc:00:11:22', -48, 36], ['', 'de:ad:be:ef:00:01', -60, 6], ['Cafe, 2nd floor', '00:01:02:03:04:05', -80, 11]]);
});
test('hostile scan text stays small and harmless', () => {
  assert.deepEqual(parseNear(''), []);
  assert.ok(parseNear(Array.from({ length: 5000 }, (_, i) => 'x,02:00:00:00:' + (i >> 8).toString(16) + ':' + (i & 255).toString(16) + ',-5000,9999').join('\n')).every((x) => x.rssi === null && x.channel === null));
  assert.equal(parseNear('a‮b,02:00:00:00:00:01,-40,1')[0].ssid, 'ab');
  const t = Date.now(); parseNear('a:'.repeat(100000)); assert.ok(Date.now() - t < 2000);
});
const f = (section, label, value) => ({ section, label, value });
test('sums a device up', () => {
  assert.deepEqual(sum([f('a', 'Maker', 'Acme'), f('a', 'Model', 'Acme X1'), f('b', 'Name', 'Den'), f('b', 'MAC', 'AA:BB:CC:00:11:22')]), { name: 'Den', what: 'Acme X1', system: undefined, mac: 'aa:bb:cc:00:11:22' });
  assert.equal(sum([f('a', 'Maker', 'Acme'), f('a', 'Model', 'X1')]).what, 'Acme X1');
  assert.deepEqual(sum([]), { name: undefined, what: undefined, system: undefined, mac: undefined });
});
test('order, groups and report', () => {
  assert.deepEqual([{ ip: '10.0.0.10' }, { ip: '10.0.0.9' }].sort(byAddress).map((x) => x.ip), ['10.0.0.9', '10.0.0.10']);
  assert.deepEqual(grouped([f('a', '1', 'x'), f('b', '2', 'y'), f('a', '3', 'z')]).map(([n, x]) => [n, x.length]), [['a', 2], ['b', 1]]);
  assert.match(report({ ssid: null, cidr: '10.0.0.0/24' }, 'now', [{ ip: '10.0.0.1', ms: 1, ports: [80], facts: [f('Port 80', 'Title', 'x')] }, { ip: '10.0.0.2', ms: 1 }]), /open ports: 80\n {2}Port 80 \| Title: x\n\n10.0.0.2, not inspected/);
});
