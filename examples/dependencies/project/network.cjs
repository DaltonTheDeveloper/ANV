'use strict';
// Same image/program/address positive and negative fixture. Only public canary
// bytes cross the control connection; no dependency registry or auth is used.
const assert = require('node:assert/strict');
const net = require('node:net');
const [host, portText, expected] = process.argv.slice(2);
assert.equal(net.isIP(host), 4);
assert.match(portText, /^[1-9][0-9]{0,4}$/);
assert.ok(Number(portText) <= 65535);
assert.ok(['reachable', 'blocked'].includes(expected));
const socket = net.createConnection({ host, port: Number(portText) });
let response = '';
socket.setTimeout(2000);
socket.on('connect', () => {
  assert.equal(expected, 'reachable', 'offline canary unexpectedly connected');
  socket.end('ANV_SYNTHETIC_NETWORK_CANARY\n');
});
socket.on('data', chunk => {
  response += chunk.toString('ascii');
  assert.ok(response.length <= 128);
});
socket.on('end', () => {
  assert.equal(expected, 'reachable');
  assert.equal(response, 'ANV_SYNTHETIC_NETWORK_ACK\n');
  process.stdout.write('ANV_NETWORK_CANARY_REACHABLE\n');
});
socket.on('timeout', () => { throw new Error('canary timeout is not a verified refusal'); });
socket.on('error', error => {
  assert.equal(expected, 'blocked');
  assert.ok(['ENETUNREACH', 'EHOSTUNREACH', 'ECONNREFUSED'].includes(error.code));
  process.stdout.write('ANV_NETWORK_CANARY_BLOCKED\n');
});
