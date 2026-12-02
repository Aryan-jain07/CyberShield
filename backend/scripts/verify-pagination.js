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
  ...Array.from({ length: 40 }, (_value, index) => {
    const number = index + 1;
    const score = number % 10 === 0
      ? 9.8
      : number % 5 === 0
        ? 8.2
        : 4.0 + ((number % 35) / 10);
    const status = number % 9 === 0
      ? 'PATCHED'
      : number % 7 === 0
        ? 'MITIGATED'
        : 'OPEN';
    return {
      vuln_id: index + 101,
      cve_id: `CVE-2025-${String(1000 + number).padStart(4, '0')}`,
      description: `Synthetic vulnerability ${number} retained exclusively for the CyberShield demonstration dataset.`,
      status,
      cvss_score: score,
      software_id: (index % 2) + 101,
      source_severity: null,
      cvss_metrics: {},
      source_published_at: null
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
    source_published_at: '2026-03-02T00:00:00.000Z'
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
function matchingVulnerabilities(text, values) {
  let matches = vulnerabilityRows;
  const severityFilter = text.match(/\(TEST_NORMALIZED_SEVERITY\)=\$(\d+)/);
  if (severityFilter) {
    const severity = values[Number(severityFilter[1]) - 1];
    matches = matches.filter((row) => normalizeVulnerabilitySeverity({
      severity: row.source_severity,
      cvssMetrics: row.cvss_metrics,
      cvssScore: row.cvss_score
    }) === severity);
  }
  const statusFilter = text.match(/v\.status=\$(\d+)/);
  if (statusFilter) {
    const status = values[Number(statusFilter[1]) - 1];
    matches = matches.filter((row) => row.status === status);
  }
  const softwareFilter = text.match(/filter_sv\.software_id=\$(\d+)/);
  if (softwareFilter) {
    const softwareId = Number(values[Number(softwareFilter[1]) - 1]);
    matches = matches.filter((row) => row.software_id === softwareId);
  }
  const searchFilter = text.match(/v\.cve_id ILIKE \$(\d+)/);
  if (searchFilter) {
    const search = values[Number(searchFilter[1]) - 1].replace(/%/g, '').toLowerCase();
    matches = matches.filter((row) =>
      row.cve_id.toLowerCase().includes(search) || (row.description || '').toLowerCase().includes(search));
  }
  return matches;
}
function sortVulnerabilities(rows, text) {
  const byId = (direction) => (left, right) => (left.vuln_id - right.vuln_id) * direction;
  const byCve = (left, right) => left.cve_id.localeCompare(right.cve_id) || byId(1)(left, right);
  const byNullableValue = (leftValue, rightValue, direction) => {
    if (leftValue == null) return rightValue == null ? 0 : 1;
    if (rightValue == null) return -1;
    return (leftValue - rightValue) * direction;
  };
  const byScore = (direction) => (left, right) =>
    byNullableValue(left.cvss_score == null ? null : Number(left.cvss_score),
      right.cvss_score == null ? null : Number(right.cvss_score), direction)
    || byCve(left, right);
  const byDate = (direction) => (left, right) => {
    const value = (date) => date == null
      ? null
      : String(date).toLowerCase() === 'infinity'
        ? Number.POSITIVE_INFINITY
        : String(date).toLowerCase() === '-infinity'
          ? Number.NEGATIVE_INFINITY
          : Date.parse(date);
    return byNullableValue(value(left.source_published_at), value(right.source_published_at), direction)
      || byCve(left, right);
  };
  let compare = byId(-1);
  if (text.includes('ORDER BY v.cvss_score ASC NULLS LAST')) compare = byScore(1);
  else if (text.includes('ORDER BY v.cvss_score DESC NULLS LAST')) compare = byScore(-1);
  else if (text.includes("ORDER BY CASE (TEST_NORMALIZED_SEVERITY) WHEN 'LOW' THEN 1")) {
    const ranks = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
    compare = (left, right) =>
      (ranks[normalizeVulnerabilitySeverity({ severity: left.source_severity, cvssMetrics: left.cvss_metrics, cvssScore: left.cvss_score })] || 5)
        - (ranks[normalizeVulnerabilitySeverity({ severity: right.source_severity, cvssMetrics: right.cvss_metrics, cvssScore: right.cvss_score })] || 5)
      || byCve(left, right);
  } else if (text.includes("ORDER BY CASE (TEST_NORMALIZED_SEVERITY) WHEN 'CRITICAL' THEN 4")) {
    const ranks = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
    compare = (left, right) =>
      (ranks[normalizeVulnerabilitySeverity({ severity: right.source_severity, cvssMetrics: right.cvss_metrics, cvssScore: right.cvss_score })] || 0)
        - (ranks[normalizeVulnerabilitySeverity({ severity: left.source_severity, cvssMetrics: left.cvss_metrics, cvssScore: left.cvss_score })] || 0)
      || byCve(left, right);
  } else if (text.includes('ORDER BY vi.source_published_at ASC NULLS LAST')) compare = byDate(1);
  else if (text.includes('ORDER BY vi.source_published_at DESC NULLS LAST')) compare = byDate(-1);
  else if (text.includes('ORDER BY v.cve_id ASC')) {
    compare = (left, right) => left.cve_id.localeCompare(right.cve_id) || byId(1)(left, right);
  } else if (text.includes('ORDER BY v.cve_id DESC')) {
    compare = (left, right) => right.cve_id.localeCompare(left.cve_id) || byId(1)(left, right);
  } else if (text.includes('ORDER BY v.vuln_id ASC')) compare = byId(1);
  return [...rows].sort(compare);
}
const fakePostgres = {
  query: async (text, values = []) => {
    queries.push({ text, values });
    if (text.startsWith('SELECT COUNT(DISTINCT v.vuln_id)')) {
      return { rows: [{ count: String(matchingVulnerabilities(text, values).length) }] };
    }
    if (text.startsWith('SELECT vi.*,v.*') && text.includes('WHERE v.vuln_id=$1')) {
      const row = vulnerabilityRows.find((candidate) => candidate.vuln_id === Number(values[0]));
      const rows = row ? [{
          ...row,
          intelligence_id: null,
          normalized_severity: normalizeVulnerabilitySeverity({
            severity: row.source_severity,
            cvssMetrics: row.cvss_metrics,
            cvssScore: row.cvss_score
          })
        }] : [];
      return { rows, rowCount: rows.length };
    }
    if (/FROM software s\s+LEFT JOIN software_vuln sv/.test(text)) {
      return {
        rows: Number(values[1]) === 101
          ? [{
            software_id: 101,
            name: 'SecureBrowse',
            vendor: 'Northstar Labs',
            version: '1.3.1',
            match_type: null,
            evidence: null,
            analyst_verified: null
          }]
          : []
      };
    }
    if (text.includes('FROM vulnerability_software_match vm JOIN asset_software aws')) {
      return { rows: [] };
    }
    if (text.includes('FROM vulnerability v LEFT JOIN vulnerability_intelligence vi')) {
      const sorted = sortVulnerabilities(matchingVulnerabilities(text, values), text);
      const pageSize = values[values.length - 2];
      const offset = values[values.length - 1];
      return { rows: sorted.slice(offset, offset + pageSize) };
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
  const getVulnerabilityPage = async (query) => {
    const response = await fetch(`${baseUrl}/api/vulnerabilities?${query}`);
    const data = await response.json();
    assert.equal(response.status, 200, JSON.stringify(data));
    return data;
  };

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
      total: 106,
      page_count: 3
    });
    assert.ok(vulnerabilityPage.items.some((row) => row.vuln_id === 61 && row.normalized_severity === 'HIGH'));
    assert.ok(vulnerabilityPage.items.some((row) => row.vuln_id === 62 && row.normalized_severity === 'MEDIUM'));
    assert.ok([63, 64, 65, 66].every((id) => vulnerabilityPage.items.some((row) => row.vuln_id === id)));

    const vulnerabilitySql = queries.filter(({ text }) =>
      text.includes('FROM vulnerability v') && text.includes('vulnerability_intelligence vi'));
    const vulnerabilityRowsQuery = vulnerabilitySql.find(({ text }) => text.includes('LIMIT $'));
    const vulnerabilityCountQuery = vulnerabilitySql.find(({ text }) => text.startsWith('SELECT COUNT(DISTINCT v.vuln_id)'));
    assert.ok(vulnerabilityRowsQuery);
    assert.ok(vulnerabilityCountQuery);
    for (const { text } of [vulnerabilityRowsQuery, vulnerabilityCountQuery]) {
      assert.ok(!text.includes('vi.source_published_at IS NOT NULL'));
      assert.ok(!text.includes('isfinite(vi.source_published_at)'));
      assert.ok(!text.includes("(TEST_NORMALIZED_SEVERITY) IN ('CRITICAL','HIGH','MEDIUM','LOW')"));
    }
    assert.deepEqual(vulnerabilityRowsQuery.values.slice(0, -2), vulnerabilityCountQuery.values);

    const secondVulnerabilityPage = await fetch(`${baseUrl}/api/vulnerabilities?page=2&page_size=50`);
    const secondPageData = await secondVulnerabilityPage.json();
    const firstPageIds = new Set(vulnerabilityPage.items.map((row) => row.vuln_id));
    assert.equal(secondPageData.items.length, 50);
    assert.ok(secondPageData.items.every((row) => !firstPageIds.has(row.vuln_id)));
    const thirdVulnerabilityPage = await fetch(`${baseUrl}/api/vulnerabilities?page=3&page_size=50`);
    const thirdPageData = await thirdVulnerabilityPage.json();
    assert.equal(thirdPageData.items.length, 6);
    assert.equal(thirdPageData.pagination.page_count, 3);
    const allVulnerabilityIds = [
      ...vulnerabilityPage.items,
      ...secondPageData.items,
      ...thirdPageData.items
    ].map((row) => row.vuln_id);
    assert.equal(new Set(allVulnerabilityIds).size, 106);

    const sortedVulnerabilities = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50&sort=cvss_desc`);
    const sortedPageData = await sortedVulnerabilities.json();
    const scores = sortedPageData.items.map((row) => Number(row.cvss_score));
    assert.ok(scores.every((score, index) => index === 0 || scores[index - 1] >= score));

    const scoreAsc = await getVulnerabilityPage('search=CVE-2026-006&sort=cvss_asc&page=1&page_size=50');
    const scoreDesc = await getVulnerabilityPage('search=CVE-2026-006&sort=cvss_desc&page=1&page_size=50');
    assert.deepEqual(scoreAsc.items.map((row) => row.vuln_id), [66, 60, 61, 63, 62, 64, 65]);
    assert.deepEqual(scoreDesc.items.map((row) => row.vuln_id), [61, 63, 60, 66, 62, 64, 65]);
    assert.ok(queries.some(({ text }) => text.includes('ORDER BY v.cvss_score ASC NULLS LAST, v.cve_id ASC, v.vuln_id ASC LIMIT')));
    assert.ok(queries.some(({ text }) => text.includes('ORDER BY v.cvss_score DESC NULLS LAST, v.cve_id ASC, v.vuln_id ASC LIMIT')));

    const severityAsc = await getVulnerabilityPage('search=CVE-2026-006&sort=severity_asc&page=1&page_size=50');
    const severityDesc = await getVulnerabilityPage('search=CVE-2026-006&sort=severity_desc&page=1&page_size=50');
    assert.deepEqual(severityAsc.items.map((row) => row.vuln_id), [60, 62, 61, 63, 64, 65, 66]);
    assert.deepEqual(severityDesc.items.map((row) => row.vuln_id), [61, 63, 62, 60, 64, 65, 66]);
    assert.deepEqual(severityAsc.items.map((row) => row.normalized_severity), ['LOW', 'MEDIUM', 'HIGH', 'HIGH', 'UNRATED', 'UNRATED', 'NONE']);
    assert.deepEqual(severityDesc.items.map((row) => row.normalized_severity), ['HIGH', 'HIGH', 'MEDIUM', 'LOW', 'UNRATED', 'UNRATED', 'NONE']);
    assert.ok(queries.some(({ text }) => text.includes("WHEN 'LOW' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'HIGH' THEN 3 WHEN 'CRITICAL' THEN 4 ELSE 5 END ASC, v.cve_id ASC, v.vuln_id ASC LIMIT")));
    assert.ok(queries.some(({ text }) => text.includes("WHEN 'CRITICAL' THEN 4 WHEN 'HIGH' THEN 3 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 1 ELSE 0 END DESC, v.cve_id ASC, v.vuln_id ASC LIMIT")));

    const allSeverityAscPage1 = await getVulnerabilityPage('sort=severity_asc&page=1&page_size=100');
    const allSeverityAscPage2 = await getVulnerabilityPage('sort=severity_asc&page=2&page_size=100');
    const severityRank = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4, NONE: 5, UNRATED: 5 };
    const allSeverityAsc = [...allSeverityAscPage1.items, ...allSeverityAscPage2.items];
    assert.equal(allSeverityAsc.length, 106);
    assert.ok(allSeverityAsc.every((row, index) =>
      index === 0 || severityRank[allSeverityAsc[index - 1].normalized_severity] <= severityRank[row.normalized_severity]));
    assert.equal(allSeverityAsc[0].normalized_severity, 'LOW');
    assert.equal(allSeverityAsc.at(-1).normalized_severity, 'NONE');

    const allSeverityDescPage1 = await getVulnerabilityPage('sort=severity_desc&page=1&page_size=100');
    const allSeverityDescPage2 = await getVulnerabilityPage('sort=severity_desc&page=2&page_size=100');
    const descendingSeverityRank = { CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4, NONE: 5, UNRATED: 5 };
    const allSeverityDesc = [...allSeverityDescPage1.items, ...allSeverityDescPage2.items];
    assert.equal(allSeverityDesc.length, 106);
    assert.ok(allSeverityDesc.every((row, index) =>
      index === 0 || descendingSeverityRank[allSeverityDesc[index - 1].normalized_severity] <= descendingSeverityRank[row.normalized_severity]));
    assert.equal(allSeverityDesc[0].normalized_severity, 'CRITICAL');
    assert.ok(['NONE', 'UNRATED'].includes(allSeverityDesc.at(-1).normalized_severity));
    assert.ok(allSeverityDesc.slice(-3).every((row) => ['NONE', 'UNRATED'].includes(row.normalized_severity)));

    const publishedAsc = await getVulnerabilityPage('search=CVE-2026-006&sort=published_asc&page=1&page_size=50');
    const publishedDesc = await getVulnerabilityPage('search=CVE-2026-006&sort=published_desc&page=1&page_size=50');
    assert.deepEqual(publishedAsc.items.map((row) => row.vuln_id), [60, 61, 62, 65, 66, 64, 63]);
    assert.deepEqual(publishedDesc.items.map((row) => row.vuln_id), [64, 66, 62, 65, 60, 61, 63]);
    assert.equal(publishedAsc.items.at(-1).source_published_at, null);
    assert.equal(publishedDesc.items.at(-1).source_published_at, null);
    assert.ok(queries.some(({ text }) => text.includes('ORDER BY vi.source_published_at ASC NULLS LAST, v.cve_id ASC, v.vuln_id ASC LIMIT')));
    assert.ok(queries.some(({ text }) => text.includes('ORDER BY vi.source_published_at DESC NULLS LAST, v.cve_id ASC, v.vuln_id ASC LIMIT')));

    const syntheticScorePage1 = await getVulnerabilityPage('search=Synthetic%20vulnerability&sort=cvss_asc&page=1&page_size=20');
    const syntheticScorePage2 = await getVulnerabilityPage('search=Synthetic%20vulnerability&sort=cvss_asc&page=2&page_size=20');
    assert.equal(syntheticScorePage1.pagination.total, 40);
    assert.equal(syntheticScorePage1.pagination.page_count, 2);
    assert.equal(syntheticScorePage1.items.length, 20);
    assert.equal(syntheticScorePage2.items.length, 20);
    const syntheticScorePages = [...syntheticScorePage1.items, ...syntheticScorePage2.items];
    assert.equal(new Set(syntheticScorePages.map((row) => row.vuln_id)).size, 40);
    assert.ok(syntheticScorePages.every((row, index) =>
      index === 0
      || syntheticScorePages[index - 1].cvss_score < row.cvss_score
      || (syntheticScorePages[index - 1].cvss_score === row.cvss_score
        && syntheticScorePages[index - 1].cve_id.localeCompare(row.cve_id) < 0)));

    const cvePage1 = await getVulnerabilityPage('search=Synthetic%20vulnerability&sort=cve_asc&page=1&page_size=20');
    const cvePage2 = await getVulnerabilityPage('search=Synthetic%20vulnerability&sort=cve_asc&page=2&page_size=20');
    assert.equal(cvePage1.items[0].cve_id, 'CVE-2025-1001');
    assert.equal(cvePage2.items[0].cve_id, 'CVE-2025-1021');
    const cvePages = [...cvePage1.items, ...cvePage2.items];
    assert.equal(new Set(cvePages.map((row) => row.cve_id)).size, 40);
    assert.ok(cvePages.every((row, index) => index === 0 || cvePages[index - 1].cve_id < row.cve_id));
    const cveDescPage1 = await getVulnerabilityPage('search=Synthetic%20vulnerability&sort=cve_desc&page=1&page_size=20');
    const cveDescPage2 = await getVulnerabilityPage('search=Synthetic%20vulnerability&sort=cve_desc&page=2&page_size=20');
    assert.equal(cveDescPage1.items[0].cve_id, 'CVE-2025-1040');
    assert.equal(cveDescPage2.items[0].cve_id, 'CVE-2025-1020');
    const cveDescPages = [...cveDescPage1.items, ...cveDescPage2.items];
    assert.equal(new Set(cveDescPages.map((row) => row.cve_id)).size, 40);
    assert.ok(cveDescPages.every((row, index) => index === 0 || cveDescPages[index - 1].cve_id > row.cve_id));
    assert.ok(queries.some(({ text }) => text.includes('ORDER BY v.cve_id ASC, v.vuln_id ASC LIMIT')));
    assert.ok(queries.some(({ text }) => text.includes('ORDER BY v.cve_id DESC, v.vuln_id ASC LIMIT')));

    const highPage1 = await getVulnerabilityPage('severity=HIGH&sort=severity_desc&page=1&page_size=10');
    const highPage2 = await getVulnerabilityPage('severity=HIGH&sort=severity_desc&page=2&page_size=10');
    const highPage3 = await getVulnerabilityPage('severity=HIGH&sort=severity_desc&page=3&page_size=10');
    assert.equal(highPage1.pagination.total, 25);
    assert.equal(highPage1.pagination.page_count, 3);
    assert.deepEqual([highPage1.items.length, highPage2.items.length, highPage3.items.length], [10, 10, 5]);
    const highFilteredPages = [...highPage1.items, ...highPage2.items, ...highPage3.items];
    assert.equal(new Set(highFilteredPages.map((row) => row.vuln_id)).size, 25);
    assert.ok(highFilteredPages.every((row) => row.normalized_severity === 'HIGH'));
    assert.ok(highFilteredPages.every((row, index) => index === 0 || highFilteredPages[index - 1].cve_id.localeCompare(row.cve_id) < 0));
    const searchedHighPage1 = await getVulnerabilityPage('search=CVE-2026-006&severity=HIGH&sort=cve_asc&page=1&page_size=1');
    const searchedHighPage2 = await getVulnerabilityPage('search=CVE-2026-006&severity=HIGH&sort=cve_asc&page=2&page_size=1');
    assert.deepEqual(searchedHighPage1.items.map((row) => row.cve_id), ['CVE-2026-0061']);
    assert.deepEqual(searchedHighPage2.items.map((row) => row.cve_id), ['CVE-2026-0063']);
    assert.equal(searchedHighPage1.pagination.total, 2);

    const highVulnerabilities = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50&severity=HIGH&sort=cvss_desc`);
    const highPageData = await highVulnerabilities.json();
    assert.equal(highPageData.pagination.total, 25);
    assert.ok(highPageData.items.every((row) => row.normalized_severity === 'HIGH'));

    const softwareVulnerabilities = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50&software_id=101`);
    const softwarePageData = await softwareVulnerabilities.json();
    assert.equal(softwarePageData.pagination.total, 51);

    const syntheticVulnerabilities = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50&search=Synthetic%20vulnerability`);
    const syntheticPageData = await syntheticVulnerabilities.json();
    assert.equal(syntheticPageData.pagination.total, 40);
    assert.equal(syntheticPageData.items.length, 40);
    assert.equal(syntheticPageData.pagination.page_count, 1);
    const syntheticByCve = new Map(syntheticPageData.items.map((row) => [row.cve_id, row]));
    assert.equal(syntheticByCve.size, 40);
    assert.equal(syntheticByCve.get('CVE-2025-1001').description, 'Synthetic vulnerability 1 retained exclusively for the CyberShield demonstration dataset.');
    assert.equal(syntheticByCve.get('CVE-2025-1001').cvss_score, 4.1);
    assert.equal(syntheticByCve.get('CVE-2025-1001').normalized_severity, 'MEDIUM');
    assert.equal(syntheticByCve.get('CVE-2025-1001').status, 'OPEN');
    assert.equal(syntheticByCve.get('CVE-2025-1001').source_published_at, null);
    assert.equal(syntheticByCve.get('CVE-2025-1040').cvss_score, 9.8);
    assert.equal(syntheticByCve.get('CVE-2025-1040').normalized_severity, 'CRITICAL');

    const emptyPage = await getVulnerabilityPage('search=no-matching-vulnerability&sort=published_desc&page=1&page_size=50');
    assert.deepEqual(emptyPage.items, []);
    assert.deepEqual(emptyPage.pagination, { page: 1, page_size: 50, total: 0, page_count: 0 });

    const rejectedSort = await fetch(`${baseUrl}/api/vulnerabilities?page=1&page_size=50&sort=cvss_desc%3BDROP%20TABLE%20vulnerability`);
    assert.equal(rejectedSort.status, 400);

    const syntheticDetailResponse = await fetch(`${baseUrl}/api/vulnerabilities/101`);
    const syntheticDetail = await syntheticDetailResponse.json();
    assert.equal(syntheticDetailResponse.status, 200, JSON.stringify(syntheticDetail));
    assert.equal(syntheticDetail.cve_id, 'CVE-2025-1001');
    assert.deepEqual(syntheticDetail.affected_software, [{
      software_id: 101,
      name: 'SecureBrowse',
      vendor: 'Northstar Labs',
      version: '1.3.1',
      match_type: null,
      evidence: null,
      analyst_verified: null
    }]);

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
