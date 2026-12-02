'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  DEMO_SOURCE,
  SCENARIOS,
  TARGETS,
  assertLocalDemoTarget,
  getSeedPlan,
  makeIndicator,
  parseSeedArguments,
  requireDemoUserPassword
} = require('./seed-demo-data');

assert.equal(DEMO_SOURCE, 'CyberShield Synthetic Demo');
assert.equal(SCENARIOS.length, 5);
assert.deepEqual(
  SCENARIOS.map((scenario) => scenario.category).sort(),
  ['Data Breach', 'Malware', 'Phishing', 'Ransomware', 'Unauthorized Access'].sort()
);
assert.equal(TARGETS.incidents, 90);
assert.equal(TARGETS.mongo_indicators, 175);
assert.ok(SCENARIOS.every((scenario) => scenario.description.startsWith('Synthetic demonstration:')));

assert.deepEqual(parseSeedArguments([]), { apply: false });
assert.deepEqual(parseSeedArguments(['--dry-run']), { apply: false });
assert.deepEqual(parseSeedArguments(['--apply']), { apply: true });
assert.throws(() => parseSeedArguments(['--apply', '--dry-run']));
assert.throws(() => parseSeedArguments(['--force']));

assert.doesNotThrow(() => assertLocalDemoTarget(
  { host: 'localhost' },
  'mongodb://localhost:27017/cybershield'
));
assert.doesNotThrow(() => assertLocalDemoTarget(
  { connectionString: 'postgresql://localhost:5432/cybershield' },
  'mongodb://127.0.0.1:27017/cybershield'
));
assert.throws(() => assertLocalDemoTarget(
  { host: 'db.example.com' },
  'mongodb://localhost:27017/cybershield'
), /restricted to localhost or loopback/);
assert.throws(() => assertLocalDemoTarget(
  { host: 'localhost' },
  'mongodb+srv://cluster.example.com/cybershield'
), /restricted to localhost or loopback/);
assert.throws(() => requireDemoUserPassword('short'));
assert.equal(requireDemoUserPassword('x'.repeat(16)).length, 16);

const seederSource = fs.readFileSync(path.join(__dirname, 'seed-demo-data.js'), 'utf8');
const mongoSeederSource = fs.readFileSync(path.join(__dirname, '../../mongodb/seed.js'), 'utf8');
for (const source of [seederSource, mongoSeederSource]) {
  assert.doesNotMatch(
    source,
    /\b(?:DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?|DROP\s+(?:TABLE|COLLECTION)|deleteMany\s*\()/i
  );
  assert.doesNotMatch(source, /\bUPDATE\s+\w+\s+SET\b/i);
  assert.match(source, /\$setOnInsert/);
}
assert.match(seederSource, /ON CONFLICT[\s\S]{0,120}DO NOTHING/i);
assert.match(seederSource, /ON CONFLICT \(email\) DO NOTHING/i);
assert.match(seederSource, /WHERE NOT EXISTS/i);
assert.match(
  seederSource,
  /SELECT intelligence_id, source_name FROM vulnerability_intelligence/
);
assert.ok(
  seederSource.indexOf('if (!apply)') < seederSource.indexOf('const postgresResult = await seedPostgres'),
  'write operations must remain behind the explicit apply guard'
);
assert.match(seederSource, /if \(apply\) assertLocalDemoTarget\(postgres, mongoUri\)/);
assert.match(seederSource, /SYNTHETIC DEMO ONLY/);

const indicators = Array.from({ length: 250 }, (_value, index) => makeIndicator(index + 1));
assert.equal(new Set(indicators.map((item) => `${item.type}:${item.value}`)).size, indicators.length);
assert.deepEqual(makeIndicator(1), makeIndicator(1));
assert.deepEqual(makeIndicator(1), { type: 'IP', value: '198.51.100.1' });
assert.deepEqual(makeIndicator(2), { type: 'DOMAIN', value: 'demo-threat-002.example.test' });

const plan = getSeedPlan({ users: 10, incidents: 100, mongo_indicators: 3 });
assert.equal(plan.users.add, 8);
assert.equal(plan.incidents.add, 0);
assert.equal(plan.mongo_indicators.add, 172);

console.log('Demo seed safety, planning, and deterministic record checks passed.');
