'use strict';
// Same lock and real npm, fresh guest-only cache with no seed: exact ENOTCACHED.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { spawnSync } = require('node:child_process');
assert.equal(process.getuid(), 65534);
assert.equal(process.cwd(), '/work');
assert.equal(fs.existsSync('/work/.npmrc'), false);
const base = fs.mkdtempSync('/work/.anv-home/npm-miss-');
for (const name of ['home','cache','tmp']) fs.mkdirSync(`${base}/${name}`, {mode:0o700});
for (const name of ['user.npmrc','global.npmrc']) fs.writeFileSync(`${base}/${name}`, '', {flag:'wx',mode:0o600});
const result = spawnSync('/usr/local/bin/npm', ['ci','--offline','--ignore-scripts','--no-audit','--no-fund',
  '--registry=https://registry.npmjs.org/',`--cache=${base}/cache`,`--userconfig=${base}/user.npmrc`,
  `--globalconfig=${base}/global.npmrc`,'--loglevel=error'], {
  cwd:'/work',env:{PATH:'/usr/local/bin:/usr/bin:/bin',HOME:`${base}/home`,TMPDIR:`${base}/tmp`,LC_ALL:'C'},
  input:'',encoding:'utf8',timeout:60000,maxBuffer:65536
});
assert.equal(result.error, undefined);
assert.equal(result.signal, null);
assert.ok(Number.isInteger(result.status) && result.status > 0);
assert.match(result.stderr, /ENOTCACHED/);
assert.equal(fs.existsSync('/work/node_modules/semver/package.json'), false);
assert.equal(fs.existsSync('/work/install-hook-ran.txt'), false);
process.stdout.write('ANV_LOCKED_NODE_EMPTY_CACHE_ENOTCACHED_PASS\n');
