'use strict';

const assert = require('node:assert/strict');
const Module = require('node:module');
const path = require('node:path');
const express = require('express');
const { parsePagination, paginationMetadata } = require('../src/lib/pagination');

assert.equal(parsePagination({}), null);
assert.deepEqual(parsePagination({ page: '2', page_size: '20' }), {
  page: 2,
  pageSize: 20,
  offset: 20
});
assert.deepEqual(parsePagination({ page_size: '100' }), {
  page: 1,
  pageSize: 100,
  offset: 0
});
assert.deepEqual(paginationMetadata(2, 20, 45), {
  page: 2,
  page_size: 20,
  total: 45,
  page_count: 3
});

for (const query of [
  { page: '0' },
  { page: '1.2' },
  { page: String(Number.MAX_SAFE_INTEGER), page_size: '100' },
  { page_size: '0' },
  { page_size: '101' },
  { page_size: 'nope' }
]) {
  assert.throws(() => parsePagination(query), { status: 400 });
}

const assets = [
  { asset_id: 1, hostname: 'endpoint-1' },
  { asset_id: 2, hostname: 'endpoint-2' },
  { asset_id: 3, hostname: 'endpoint-3' }
];
const incidents = [
  { incident_id: 1, title: 'Incident 1' },
  { incident_id: 2, title: 'Incident 2' },
  { incident_id: 3, title: 'Incident 3' }
];
const queries = [];
const fakePostgres = {
  query: async (text, values = []) => {
    queries.push({ text, values });
    if (text.startsWith('SELECT COUNT(*) FROM asset')) {
      return { rows: [{ count: String(assets.length) }] };
    }
    if (text.startsWith('SELECT COUNT(*) FROM vw_incident_summary')) {
      return { rows: [{ count: String(incidents.length) }] };
    }
    if (text.includes('FROM asset a LEFT JOIN')) {
      if (text.includes('LIMIT $')) {
        return { rows: assets.slice(values[1], values[1] + values[0]) };
      }
      return { rows: assets };
    }
    if (text.includes('FROM vw_incident_summary')) {
      return { rows: incidents.slice(values[1], values[1] + values[0]) };
    }
    throw new Error(`Unexpected SQL in pagination test: ${text}`);
  },
  pool: { connect: async () => { throw new Error('Database access is not allowed in this test.'); } },
  withTransaction: async () => { throw new Error('Database access is not allowed in this test.'); }
};
const roles = {
  ADMIN: 'Admin',
  ANALYST: 'Security Analyst',
  RESPONDER: 'Incident Responder',
  RESEARCHER: 'Threat Researcher',
  VIEWER: 'Viewer'
};
const fakeServices = {
  '../src/services/audit': { writeAudit: async () => {} },
  '../src/services/correlation': { getInvestigation: async () => {}, correlateIncident: async () => {} },
  '../src/services/nlp': { analyzeIncidentText: () => ({}) },
  '../src/services/mlClassifier': { classifyIncident: async () => ({}) },
  '../src/services/vulnerabilitySync': { syncNvd: async () => {}, syncKev: async () => {}, syncAll: async () => {}, getSyncStatus: async () => ({}) },
  '../src/services/vulnerabilitySeverity': {
    normalizeVulnerabilitySeverity: () => 'LOW',
    serializeVulnerabilityRows: (rows) => rows,
    vulnerabilitySeveritySql: () => "'LOW'"
  }
};
const mocks = new Map([
  [path.resolve(__dirname, '../src/db/postgres.js'), fakePostgres],
  [path.resolve(__dirname, '../src/db/mongo.js'), { getMongoDb: async () => { throw new Error('MongoDB access is not allowed in this test.'); } }],
  [path.resolve(__dirname, '../src/config.js'), { jwtSecret: 'test-only', nvdApiKey: null, postgres: {}, frontendOrigins: [] }],
  [path.resolve(__dirname, '../src/middleware/auth.js'), {
    roles,
    authenticate: (_req, _res, next) => next(),
    authorize: () => (_req, _res, next) => next()
  }]
]);
for (const [request, service] of Object.entries(fakeServices)) {
  mocks.set(path.resolve(__dirname, request), service);
}

const originalLoad = Module._load;
Module._load = function (request, parent, isMain) {
  const resolved = Module._resolveFilename(request, parent, isMain);
  if (mocks.has(resolved)) return mocks.get(resolved);
  return originalLoad.apply(this, arguments);
};

let router;
try {
  router = require('../src/routes/api');
} finally {
  Module._load = originalLoad;
}

async function verifyRoutes() {
  const app = express();
  app.use('/api', router);
  app.use((error, _req, res, _next) => res.status(error.status || 500).json({ message: error.message }));
  const server = app.listen(0);
  await new Promise((resolve) => server.once('listening', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const legacy = await fetch(`${baseUrl}/api/assets`);
    assert.equal(legacy.status, 200);
    assert.deepEqual(await legacy.json(), assets);

    const paged = await fetch(`${baseUrl}/api/assets?page=2&page_size=1`);
    assert.equal(paged.status, 200);
    assert.deepEqual(await paged.json(), {
      items: [assets[1]],
      pagination: { page: 2, page_size: 1, total: 3, page_count: 3 }
    });
    assert.deepEqual(queries.slice(-2).map(({ values }) => values), [[1, 1], []]);

    const pagedIncidents = await fetch(`${baseUrl}/api/incidents?page=2&page_size=1`);
    assert.equal(pagedIncidents.status, 200);
    assert.deepEqual(await pagedIncidents.json(), {
      items: [incidents[1]],
      pagination: { page: 2, page_size: 1, total: 3, page_count: 3 }
    });

    const invalid = await fetch(`${baseUrl}/api/assets?page=0`);
    assert.equal(invalid.status, 400);
  } finally {
    await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
}

verifyRoutes().then(() => {
  console.log('Pagination parsing, boundaries, and backward-compatible API responses passed.');
}).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
