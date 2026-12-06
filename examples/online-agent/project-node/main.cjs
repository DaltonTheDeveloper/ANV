'use strict';
const semver = require('semver');
exports.supported = version => semver.satisfies(version, '>=22 <23');
