'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { render } = require('../src/index.js');

test('nftables text is a comment for review and a drop for an ip block', () => {
  const review = render({ action: 'review', fingerprint: 'abc', expiryMs: 10 });
  assert.match(review, /comment "hubvik abc exp 10"/);
  assert.doesNotMatch(review, /drop/);
  const block = render({ action: 'block-destination', target: '198.51.100.9', fingerprint: 'abc' });
  assert.match(block, /ip daddr 198.51.100.9 drop/);
  assert.throws(() => render({ action: 'block-destination', target: '1.2.3.4; drop' }), /invalid/);
  assert.throws(() => render({ action: 'block-destination', target: '::1#drop' }), /invalid/);
  assert.throws(() => render({ action: 'review' }, { family: 'inet;drop' }), /invalid/);
  const v6 = render({ action: 'block-destination', target: '2001:db8::9', fingerprint: 'abc' });
  assert.match(v6, /ip6 daddr 2001:db8::9 drop/);
});

test('a device is matched by MAC or source address, and a rate limit drops the excess', () => {
  const mac = render({ action: 'isolate-device', target: 'aa:bb:cc:dd:ee:ff' });
  assert.match(mac, /forward ether saddr aa:bb:cc:dd:ee:ff drop/);
  const ip = render({ action: 'isolate-device', target: '192.0.2.10' });
  assert.match(ip, /forward ip saddr 192\.0\.2\.10 drop/);
  const slow = render({ action: 'rate-limit', target: '192.0.2.10' });
  assert.match(slow, /ip saddr 192\.0\.2\.10 limit rate over 10\/second drop/);
});

test('a target that is not an address never becomes a rule', () => {
  for (const target of ['evil.example', 'camera', '999.1.1.1', 'aa:bb:cc', 'fe80::1%eth0']) {
    assert.throws(() => render({ action: 'block-destination', target }), /not an address/, target);
  }
});
