'use strict';

const assert = require('node:assert/strict');
const Module = require('node:module');
const path = require('node:path');
const express = require('express');
const { parsePagination, paginationMetadata } = require('../src/lib/pagination');
let normalizeVulnerabilitySeverity;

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
const vulnerabilityRows = [
  ...Array.from({ length: 60 }, (_value, index) => {
    const sourceSeverity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'][index % 4];
    const cvssScore = { CRITICAL: 9.1, HIGH: 8.1, MEDIUM: 5.5, LOW: 2.5 }[sourceSeverity];
    return {
      vuln_id: index + 1,
      cve_id: `CVE-2026-${String(index + 1).padStart(4, '0')}`,
      status: 'OPEN',
      cvss_score: cvssScore,
      software_id: (index % 2) + 101,
      source_severity: sourceSeverity,
      cvss_metrics: {},
      source_published_at: new Date(Date.UTC(2026, 0, index + 1)).toISOString()
    };
  }),
  {
    vuln_id: 61,
    cve_id: 'CVE-2026-0061',
    status: 'OPEN',
    cvss_score: 8.1,
    software_id: 101,
    source_severity: 'UNKNOWN',
    cvss_metrics: {},
    source_published_at: '2026-03-01T00:00:00.000Z'
  },
  {
    vuln_id: 62,
    cve_id: 'CVE-2026-0062',
    status: 'OPEN',
    cvss_score: null,
    software_id: 102,
    source_severity: 'UNKNOWN',
    cvss_metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'MEDIUM' } }] },
    source_published_at: '2026-03-02T00:00:00.000Z'
  },
  {
    vuln_id: 63,
    cve_id: 'CVE-2026-0063',
    status: 'OPEN',
    cvss_score: 8.1,
    source_severity: 'HIGH',
    cvss_metrics: {},
    source_published_at: null
  },
  {
    vuln_id: 64,
    cve_id: 'CVE-2026-0064',
    status: 'OPEN',
    cvss_score: null,
    source_severity: 'UNKNOWN',
    cvss_metrics: {},
    source_published_at: 'infinity'
  },
  {
    vuln_id: 65,
    cve_id: 'CVE-2026-0065',
    status: 'OPEN',
    cvss_score: null,
    source_severity: 'UNKNOWN',
    cvss_metrics: {},
    source_published_at: '2026-03-03T00:00:00.000Z'
  },
  {
    vuln_id: 66,
    cve_id: 'CVE-2026-0066',
    status: 'OPEN',
    cvss_score: 0,
    source_severity: 'NONE',
    cvss_metrics: {},
    source_published_at: '2026-03-04T00:00:00.000Z'
  }
];
const queries = [];
const fakePostgres = {
  query: async (text, values = []) => {
    queries.push({ text, values });
    if (text.startsWith('SELECT COUNT(DISTINCT v.vuln_id)')) {
      const eligible = vulnerabilityRows.filter((row) => {
        const normalized = normalizeVulnerabilitySeverity({
          severity: row.source_severity,
          cvssMetrics: row.cvss_metrics,
          cvssScore: row.cvss_score
        });
        return Number.isFinite(Date.parse(row.source_published_at))
          && ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(normalized)
          && (!text.includes('filter_sv.software_id=$') || values.includes(row.software_id))
          && (!values.some((value) => ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(value))
            || values.includes(normalized));
      });
      return { rows: [{ count: String(eligible.length) }] };
    }
    if (text.includes('FROM vulnerability v LEFT JOIN vulnerability_intelligence vi')) {
      let eligible = vulnerabilityRows.filter((row) => {
        const normalized = normalizeVulnerabilitySeverity({
          severity: row.source_severity,
          cvssMetrics: row.cvss_metrics,
          cvssScore: row.cvss_score
        });
        return Number.isFinite(Date.parse(row.source_published_at))
          && ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(normalized)
          && (!text.includes('filter_sv.software_id=$') || values.includes(row.software_id))
          && (!values.some((value) => ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(value))
            || values.includes(normalized));
      });
      if (text.includes('ORDER BY v.cvss_score DESC')) {
        eligible = eligible.sort((left, right) => right.cvss_score - left.cvss_score || right.vuln_id - left.vuln_id);
      } else {
        eligible = eligible.sort((left, right) => right.vuln_id - left.vuln_id);
      }
      const pageSize = values[values.length - 2];
      const offset = values[values.length - 1];
      return { rows: eligible.slice(offset, offset + pageSize) };
    }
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
  '../src/services/vulnerabilitySeverity.js': {
    normalizeVulnerabilitySeverity: (...args) => normalizeVulnerabilitySeverity(...args),
    serializeVulnerabilityRows: (rows) => rows.map((row) => ({
      ...row,
      normalized_severity: normalizeVulnerabilitySeverity({
        severity: row.source_severity,
        cvssMetrics: row.cvss_metrics,
        cvssScore: row.cvss_score
      })
    })),
    vulnerabilitySeveritySql: () => 'TEST_NORMALIZED_SEVERITY'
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
normalizeVulnerabilitySeverity = require('../src/services/vulnerabilitySeverity').normalizeVulnerabilitySeverity;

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

    const pagedVulnerabilities = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50`);
    assert.equal(pagedVulnerabilities.status, 200);
    const vulnerabilityPage = await pagedVulnerabilities.json();
    assert.equal(vulnerabilityPage.items.length, 50);
    assert.deepEqual(vulnerabilityPage.pagination, {
      page: 1,
      page_size: 50,
      total: 62,
      page_count: 2
    });
    const eligibleSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
    const isEligibleVulnerability = (row) =>
      Number.isFinite(Date.parse(row.source_published_at))
      && eligibleSeverities.includes(row.normalized_severity);
    assert.ok(vulnerabilityPage.items.every(isEligibleVulnerability));
    assert.ok(vulnerabilityPage.items.some((row) => row.vuln_id === 61 && row.normalized_severity === 'HIGH'));
    assert.ok(vulnerabilityPage.items.some((row) => row.vuln_id === 62 && row.normalized_severity === 'MEDIUM'));
    assert.ok(!vulnerabilityPage.items.some((row) => [63, 64, 65, 66].includes(row.vuln_id)));

    const vulnerabilitySql = queries.filter(({ text }) =>
      text.includes('FROM vulnerability v') && text.includes('vulnerability_intelligence vi'));
    const vulnerabilityRowsQuery = vulnerabilitySql.find(({ text }) => text.includes('LIMIT $'));
    const vulnerabilityCountQuery = vulnerabilitySql.find(({ text }) => text.startsWith('SELECT COUNT(DISTINCT v.vuln_id)'));
    assert.ok(vulnerabilityRowsQuery);
    assert.ok(vulnerabilityCountQuery);
    for (const { text } of [vulnerabilityRowsQuery, vulnerabilityCountQuery]) {
      assert.ok(text.includes('vi.source_published_at IS NOT NULL'));
      assert.ok(text.includes('isfinite(vi.source_published_at)'));
      assert.ok(text.includes("(TEST_NORMALIZED_SEVERITY) IN ('CRITICAL','HIGH','MEDIUM','LOW')"));
    }
    assert.deepEqual(vulnerabilityRowsQuery.values.slice(0, -2), vulnerabilityCountQuery.values);

    const secondVulnerabilityPage = await fetch(`${baseUrl}/api/vulnerabilities?page=2&page_size=50`);
    const secondPageData = await secondVulnerabilityPage.json();
    const firstPageIds = new Set(vulnerabilityPage.items.map((row) => row.vuln_id));
    assert.equal(secondPageData.items.length, 12);
    assert.ok(secondPageData.items.every((row) => !firstPageIds.has(row.vuln_id)));
    assert.ok(secondPageData.items.every(isEligibleVulnerability));

    const sortedVulnerabilities = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50&sort=cvss_desc`);
    const sortedPageData = await sortedVulnerabilities.json();
    const scores = sortedPageData.items.map((row) => Number(row.cvss_score));
    assert.ok(scores.every((score, index) => index === 0 || scores[index - 1] >= score));
    assert.ok(sortedPageData.items.every(isEligibleVulnerability));

    const highVulnerabilities = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50&severity=HIGH&sort=cvss_desc`);
    const highPageData = await highVulnerabilities.json();
    assert.equal(highPageData.pagination.total, 16);
    assert.ok(highPageData.items.every((row) => isEligibleVulnerability(row) && row.normalized_severity === 'HIGH'));

    const softwareVulnerabilities = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50&software_id=101`);
    const softwarePageData = await softwareVulnerabilities.json();
    assert.equal(softwarePageData.pagination.total, 31);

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
