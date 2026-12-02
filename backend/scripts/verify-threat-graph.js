const assert = require('node:assert/strict');
const { createRelationshipGraph } = require('../src/services/relationshipGraph');

function node(id) {
  return { id, type: id.split(':')[0], entity_id: id.split(':')[1], label: id };
}

function edge(source, target, id) {
  return {
    id,
    source_record_id: id,
    source,
    target,
    relationship: 'LINKED_TO',
    source_system: 'test',
    evidence: { record_id: id }
  };
}

const rootId = 'incident:1';
const graph = createRelationshipGraph(node(rootId));
for (const id of [rootId, 'asset:1', 'indicator:1', 'actor:1', 'technique:T1', 'incident:2']) {
  graph.addNode(node(id));
}
graph.addNode({ ...node('asset:1'), properties: { duplicate: true } });
graph.addEdge(edge(rootId, 'asset:1', 'incident-asset'));
graph.addEdge(edge(rootId, 'asset:1', 'incident-asset'));
graph.addEdge(edge('asset:1', 'incident:2', 'shared-asset'));
graph.addEdge(edge(rootId, 'indicator:1', 'incident-indicator'));
graph.addEdge(edge('indicator:1', 'actor:1', 'actor-indicator'));
graph.addEdge(edge('actor:1', 'technique:T1', 'actor-technique'));
graph.addEdge(edge('incident:2', rootId, 'cycle'));
const result = graph.finalize();

assert.equal(result.nodes.filter(({ id }) => id === 'asset:1').length, 1);
assert.equal(result.edges.filter(({ id }) => id === 'incident-asset').length, 1);
assert.ok(result.paths.some((path) => path.node_ids.join('>') === 'incident:1>indicator:1>actor:1>technique:T1'));
assert.ok(result.paths.every((path) => new Set(path.node_ids).size === path.node_ids.length));
assert.ok(result.paths.every((path) => path.hop_count <= 4));
assert.equal(new Set(result.paths.map((path) => `${path.node_ids.join('>')}|${path.edge_ids.join('>')}`)).size, result.paths.length);
assert.ok(result.edges.every((item) => item.source_system && item.relationship && item.evidence));
assert.ok(result.paths.every((path) => path.steps.length === path.hop_count
  && path.steps.every((step, index) => step.from === path.node_ids[index] && step.to === path.node_ids[index + 1])));
assert.ok(result.nodes.length <= result.limits.max_nodes);
assert.ok(result.edges.length <= result.limits.max_edges);
assert.deepEqual(graph.finalize(), result);

const boundaryGraph = createRelationshipGraph(node(rootId));
boundaryGraph.addNode(node('asset:boundary'));
boundaryGraph.addEdge({
  ...edge(rootId, 'asset:boundary', 'exact-boundary'),
  source_system: 'postgres.incident_asset',
  evidence: {
    impact_type: 'AFFECTED',
    relationship_confidence: 26.6666666667
  }
});
const boundaryEdge = boundaryGraph.finalize().edges[0];
assert.equal(boundaryEdge.confidence_score, 40);
assert.equal(boundaryEdge.classification, 'PROBABLE');
assert.equal(boundaryEdge.provenance.source_type, 'table');
assert.equal(boundaryEdge.provenance.source_name, 'incident_asset');
assert.equal(boundaryEdge.provenance.source_record_id, 'exact-boundary');

const belowBoundaryGraph = createRelationshipGraph(node(rootId));
belowBoundaryGraph.addNode(node('asset:below-boundary'));
belowBoundaryGraph.addEdge({
  ...edge(rootId, 'asset:below-boundary', 'below-boundary'),
  source_system: 'postgres.incident_asset',
  evidence: {
    impact_type: 'AFFECTED',
    relationship_confidence: 26.6
  }
});
assert.equal(belowBoundaryGraph.finalize().edges[0].confidence_score, 39.99);
assert.equal(belowBoundaryGraph.finalize().edges[0].classification, 'UNVERIFIED');

const missingEvidenceGraph = createRelationshipGraph(node(rootId));
missingEvidenceGraph.addNode(node('asset:no-evidence'));
missingEvidenceGraph.addEdge({
  ...edge(rootId, 'asset:no-evidence', 'missing-evidence'),
  source_system: 'postgres.incident_asset',
  evidence: {}
});
assert.equal(missingEvidenceGraph.finalize().edges[0].classification, 'UNVERIFIED');
assert.match(missingEvidenceGraph.finalize().edges[0].explanation, /No supporting evidence attributes/);

const missingProvenanceGraph = createRelationshipGraph(node(rootId));
missingProvenanceGraph.addRelationship(node(rootId), node('asset:no-provenance'), {
  id: 'synthetic-edge-id',
  source_record_id: null,
  relationship: 'LINKED_TO',
  source_system: 'postgres.incident_asset',
  evidence: { analyst_verified: true, match_type: 'EXACT' }
});
const missingProvenanceEdge = missingProvenanceGraph.finalize().edges[0];
assert.equal(missingProvenanceEdge.provenance.source_record_id, null);
assert.equal(missingProvenanceEdge.classification, 'UNVERIFIED');

const metadataOnlyGraph = createRelationshipGraph(node(rootId));
metadataOnlyGraph.addRelationship(node(rootId), node('asset:metadata-only'), {
  id: 'metadata-only',
  source_record_id: 'metadata-only',
  relationship: 'LINKED_TO',
  source_system: 'postgres.incident_asset',
  evidence: {
    match_type: 'EXACT',
    match_status: 'VERIFIED',
    version_match: 'MATCHED',
    report_id: 'REPORT-1',
    report_title: 'Metadata is not evidence'
  }
});
assert.equal(metadataOnlyGraph.finalize().edges[0].confidence_factors.evidence_quality, 0);
assert.equal(metadataOnlyGraph.finalize().edges[0].classification, 'UNVERIFIED');

const verifiedGraph = createRelationshipGraph(node(rootId));
verifiedGraph.addNode(node('vulnerability:verified'));
verifiedGraph.addEdge({
  ...edge(rootId, 'vulnerability:verified', 'verified-match'),
  source_system: 'postgres.vulnerability_software_match',
  evidence: {
    analyst_verified: true,
    match_status: 'VERIFIED',
    version_match: 'MATCHED',
    evidence: { reason: 'Analyst confirmed affected version.' },
    matched_at: new Date('2026-01-03T00:00:00.000Z')
  }
});
const verifiedEdge = verifiedGraph.finalize().edges[0];
assert.equal(verifiedEdge.classification, 'VERIFIED');
assert.equal(verifiedEdge.provenance.timestamps.matched_at, '2026-01-03T00:00:00.000Z');
assert.match(verifiedEdge.explanation, /Analyst confirmed affected version/);

const multiHopGraph = createRelationshipGraph(node(rootId));
multiHopGraph.addNode(node('asset:multi-hop'));
multiHopGraph.addNode(node('software:multi-hop'));
multiHopGraph.addEdge({
  ...edge(rootId, 'asset:multi-hop', 'multi-hop-first'),
  source_system: 'postgres.incident_asset',
  evidence: {
    impact_type: 'AFFECTED',
    affected_at: '2026-01-01T00:00:00.000Z',
    relationship_confidence: 0.9
  }
});
multiHopGraph.addEdge({
  ...edge('asset:multi-hop', 'software:multi-hop', 'multi-hop-second'),
  source_system: 'postgres.asset_software',
  evidence: {
    installed_version: '1.2.3',
    installed_at: '2026-01-02T00:00:00.000Z',
    relationship_confidence: 0.8
  }
});
const multiHopResult = multiHopGraph.finalize();
const multiHopPath = multiHopResult.paths.find((path) => path.hop_count === 2);
assert.equal(multiHopPath.confidence_score, Math.min(
  ...multiHopPath.edge_confidence_scores.map(({ confidence_score }) => confidence_score)
));
assert.equal(multiHopPath.classification, 'PROBABLE');
assert.match(multiHopPath.explanation, /Combined confidence is the lowest edge score/);
assert.ok(multiHopResult.edges.every((item) => item.explanation && item.provenance.source_record_id));

const deterministicGraph = createRelationshipGraph(node(rootId));
deterministicGraph.addNode(node('asset:multi-hop'));
deterministicGraph.addNode(node('software:multi-hop'));
for (const item of multiHopResult.edges) {
  deterministicGraph.addEdge(item);
}
assert.deepEqual(deterministicGraph.finalize(), multiHopResult);

const scopedVulnerabilityGraph = createRelationshipGraph(node(rootId));
for (const id of [
  rootId,
  'asset:1',
  'asset:2',
  'software:shared',
  'vulnerability:scoped'
]) scopedVulnerabilityGraph.addNode(node(id));
for (const assetId of [1, 2]) {
  scopedVulnerabilityGraph.addEdge({
    ...edge(rootId, `asset:${assetId}`, `incident-asset-${assetId}`),
    relationship: 'INCIDENT_AFFECTS_ASSET',
    source_system: 'postgres.incident_asset',
    evidence: { impact_type: 'AFFECTED', relationship_confidence: 100 }
  });
  scopedVulnerabilityGraph.addEdge({
    ...edge(`asset:${assetId}`, 'software:shared', `asset-software-${assetId}`),
    relationship: 'ASSET_HAS_SOFTWARE',
    source_system: 'postgres.asset_software',
    evidence: { installed_version: '1.2.3', relationship_confidence: 100 }
  });
}
scopedVulnerabilityGraph.addEdge({
  ...edge('software:shared', 'vulnerability:scoped', 'asset-1-vulnerability-match'),
  relationship: 'SOFTWARE_HAS_VULNERABILITY',
  source_system: 'postgres.vulnerability_software_match',
  evidence: {
    asset_id: 1,
    analyst_verified: true,
    match_status: 'VERIFIED',
    version_match: 'MATCHED',
    installed_version: '1.2.3',
    version_evidence: 'The installed version is affected.'
  }
});
const scopedPaths = scopedVulnerabilityGraph.finalize().paths.filter((path) => (
  path.node_ids[path.node_ids.length - 1] === 'vulnerability:scoped'
));
const supportedAssetPath = scopedPaths.find((path) => path.node_ids[1] === 'asset:1');
const unsupportedAssetPath = scopedPaths.find((path) => path.node_ids[1] === 'asset:2');
assert.equal(supportedAssetPath.classification, 'PROBABLE');
assert.equal(unsupportedAssetPath.classification, 'UNVERIFIED');
assert.equal(unsupportedAssetPath.confidence_score, 0);
assert.match(unsupportedAssetPath.explanation, /applicability is unverified/);

const shallow = createRelationshipGraph(node(rootId), { max_depth: 2 });
for (const id of [rootId, 'asset:1', 'indicator:1', 'actor:1', 'technique:T1']) shallow.addNode(node(id));
shallow.addEdge(edge(rootId, 'indicator:1', 'incident-indicator'));
shallow.addEdge(edge('indicator:1', 'actor:1', 'actor-indicator'));
shallow.addEdge(edge('actor:1', 'technique:T1', 'actor-technique'));
assert.ok(shallow.finalize().paths.every((path) => path.hop_count <= 2));

const capped = createRelationshipGraph(node(rootId), { max_paths: 2 });
for (const id of [rootId, 'asset:1', 'indicator:1', 'actor:1']) capped.addNode(node(id));
capped.addEdge(edge(rootId, 'asset:1', 'root-asset'));
capped.addEdge(edge(rootId, 'indicator:1', 'root-indicator'));
capped.addEdge(edge('asset:1', 'actor:1', 'asset-actor'));
assert.equal(capped.finalize().paths.length, 2);
assert.equal(capped.finalize().truncated.paths, true);

const nodeCapped = createRelationshipGraph(node(rootId), { max_nodes: 2, max_edges: 1 });
assert.equal(nodeCapped.addNode(node('asset:1')), true);
assert.equal(nodeCapped.addNode(node('indicator:1')), false);
nodeCapped.addEdge(edge(rootId, 'asset:1', 'first-edge'));
nodeCapped.addEdge(edge(rootId, 'asset:1', 'second-edge'));
assert.equal(nodeCapped.finalize().truncated.nodes, true);
assert.equal(nodeCapped.finalize().truncated.edges, true);

const atomicNodeCapped = createRelationshipGraph(node(rootId), { max_nodes: 1 });
assert.equal(atomicNodeCapped.addRelationship(
  node(rootId),
  node('asset:1'),
  edge(rootId, 'asset:1', 'node-limited-edge')
), false);
assert.deepEqual(atomicNodeCapped.finalize().nodes.map(({ id }) => id), [rootId]);
assert.equal(atomicNodeCapped.finalize().truncated.nodes, true);

const atomicEdgeCapped = createRelationshipGraph(node(rootId), { max_edges: 1 });
assert.equal(atomicEdgeCapped.addRelationship(
  node(rootId),
  node('asset:1'),
  edge(rootId, 'asset:1', 'first-atomic-edge')
), true);
assert.equal(atomicEdgeCapped.addRelationship(
  node(rootId),
  node('indicator:1'),
  edge(rootId, 'indicator:1', 'edge-limited-edge')
), false);
assert.deepEqual(atomicEdgeCapped.finalize().nodes.map(({ id }) => id), ['asset:1', rootId]);
assert.equal(atomicEdgeCapped.finalize().truncated.edges, true);

async function verifyDatabaseBoundedDiscovery() {
  const postgresPath = require.resolve('../src/db/postgres');
  const mongoPath = require.resolve('../src/db/mongo');
  const incidentTwo = {
    incident_id: 2,
    title: 'Linked incident',
    severity: 'MEDIUM',
    status: 'INVESTIGATING',
    detected_at: '2026-01-02T00:00:00.000Z'
  };
  const assetOne = {
    asset_id: 1,
    hostname: 'HOST-1',
    asset_type: 'WORKSTATION',
    ip_address: '192.0.2.1',
    criticality: 'HIGH',
    impact_type: 'AFFECTED',
    affected_at: '2026-01-01T00:00:00.000Z'
  };
  const indicatorOne = {
    indicator_id: 1,
    type: 'DOMAIN',
    value: 'indicator-one.example.test',
    confidence: 90,
    first_seen: '2026-01-01T00:00:00.000Z',
    last_seen: '2026-01-02T00:00:00.000Z',
    observed_at: '2026-01-02T00:00:00.000Z',
    observation_context: 'Root incident indicator.'
  };
  const indicatorTwo = {
    indicator_id: 2,
    type: 'DOMAIN',
    value: 'indicator-two.example.test',
    confidence: 90,
    first_seen: '2026-01-01T00:00:00.000Z',
    last_seen: '2026-01-02T00:00:00.000Z',
    observed_at: '2026-01-02T00:00:00.000Z',
    observation_context: 'Mocked linked incident evidence.'
  };
  const indicatorThree = {
    indicator_id: 3,
    type: 'DOMAIN',
    value: 'report-indicator.example.test',
    confidence: 84,
    first_seen: '2026-01-03T00:00:00.000Z',
    last_seen: '2026-01-04T00:00:00.000Z'
  };
  const postgresActor = {
    actor_id: 12,
    name: 'Group 2',
    description: 'PostgreSQL actor record',
    confidence: 86
  };
  const postgresTechniques = [
    { technique_id: 20, attack_id: 'T2000', name: 'Phishing', tactic: 'Initial Access', description: 'Technique from PostgreSQL.' },
    { technique_id: 30, attack_id: 'T3000', name: 'Alternate Technique', tactic: 'Execution', description: 'Second PostgreSQL technique.' }
  ];
  const vulnerabilityMatchRow = {
    software_id: 1,
    name: 'Example Browser',
    vendor: 'Example',
    version: '1.2.3',
    vuln_id: 40,
    cve_id: 'CVE-2025-0001',
    cvss_score: 9.8,
    status: 'OPEN',
    source_severity: 'CRITICAL',
    cvss_metrics: {},
    match_id: 44,
    match_type: 'EXACT',
    analyst_verified: true,
    match_evidence: { cpe: 'cpe:2.3:a:example:browser:1.2.3:*:*:*:*:*:*:*' }
  };
  require.cache[postgresPath] = {
    id: postgresPath,
    filename: postgresPath,
    loaded: true,
    exports: {
      query: async (sql, [ids]) => {
        if (sql.includes('FROM indicator WHERE type IN')) {
          return {
            rows: [indicatorTwo, indicatorThree].filter((item) => ids.includes(item.value))
          };
        }
        if (sql.includes('FROM threat_actor WHERE name=ANY($1::TEXT[])')) {
          return { rows: ids.includes(postgresActor.name) ? [postgresActor] : [] };
        }
        if (sql.includes('FROM technique WHERE attack_id=ANY($1::VARCHAR[])')) {
          return { rows: postgresTechniques.filter((item) => ids.includes(item.attack_id)) };
        }
        if (sql.includes('FROM vulnerability_software_match vm')) {
          return { rows: ids.includes(1) || ids.includes(40) ? [vulnerabilityMatchRow] : [] };
        }
        if (sql.includes('WHERE ia.asset_id=ANY($1::INTEGER[])') && ids.includes(1)) {
          return { rows: [{ ...incidentTwo, ...assetOne }] };
        }
        if (sql.includes('FROM incident_indicator ii JOIN incident i')
          && sql.includes('WHERE i.incident_id=ANY($1::INTEGER[])') && ids.includes(2)) {
          return { rows: [{ ...incidentTwo, ...indicatorTwo }] };
        }
        return { rows: [] };
      }
    }
  };
  const intel = [{
    _id: 'mongo-threat-record-1',
    indicator: indicatorOne.value,
    type: 'DOMAIN',
    threat_actor: 'Group 2',
    techniques: ['T2000'],
    confidence: 88,
    source: 'Test intelligence',
    first_seen: new Date('2026-01-01T00:00:00.000Z'),
    evidence: { analyst_note: 'Root indicator intelligence.' }
  }, {
    _id: 'mongo-threat-record-2',
    indicator: indicatorTwo.value,
    type: 'DOMAIN',
    threat_actor: 'Group 2',
    techniques: ['T2000'],
    confidence: 88,
    source: 'Test intelligence',
    first_seen: '2026-01-01T00:00:00.000Z',
    evidence: { analyst_note: 'Mocked indicator corroboration.' }
  }, {
    _id: 'malformed-indicator-intel',
    indicator: indicatorTwo.value,
    threat_actor: 7,
    techniques: 'not-an-array'
  }, null];
  const actors = [
    {
      _id: 'mongo-actor-record-2',
      name: 'Group 2',
      aliases: ['Example Group'],
      motivation: 'Mocked motive',
      techniques: ['T2000', 'T3000'],
      confidence: 91,
      source: 'Mocked actor intelligence',
      updated_at: '2026-01-05T00:00:00.000Z'
    },
    { _id: 'malformed-actor', name: { invalid: true }, techniques: 'not-an-array' },
    null
  ];
  const reports = [
    {
      _id: 'mongo-report-record-2',
      report_id: 'REPORT-2',
      title: 'Linked campaign report',
      published_at: '2026-01-06T00:00:00.000Z',
      source: 'Mocked report source',
      confidence: 92,
      indicators: [indicatorTwo.value, indicatorThree.value],
      threat_actors: ['Group 2'],
      techniques: ['T2000', 'T3000'],
      summary: 'Report evidence supports these exact references.'
    },
    {
      _id: 'malformed-report',
      report_id: 'REPORT-BROKEN',
      title: 'Malformed report',
      indicators: 'not-an-array',
      threat_actors: null,
      techniques: { invalid: true }
    },
    null
  ];
  const fakeMongo = {
    collection(name) {
      return {
        find(filter) {
          let documents = [];
          if (name === 'threat_indicators') {
            documents = intel.filter((item) => item === null
              || (item.indicator && filter.indicator.$in.includes(item.indicator)));
          } else if (name === 'threat_actors') {
            documents = actors.filter((item) => item === null
              || typeof item.name !== 'string' || filter.$or.some((clause) => {
                if (clause.name) return clause.name.$in.includes(item.name);
                if (clause.techniques) return Array.isArray(item.techniques)
                  && item.techniques.some((attackId) => clause.techniques.$in.includes(attackId));
                return false;
              }));
          } else if (name === 'threat_reports') {
            const reportValues = (item) => Array.isArray(item.indicators)
              ? item.indicators.map((reference) => typeof reference === 'string'
                ? reference
                : reference && (reference.value || reference.indicator))
              : [];
            documents = reports.filter((item) => item === null || item.report_id === 'REPORT-BROKEN'
              || filter.$or.some((clause) => {
              if (clause.indicators) {
                return reportValues(item).some((value) => clause.indicators.$in.includes(value));
              }
              if (clause.techniques) {
                return Array.isArray(item.techniques)
                  && item.techniques.some((value) => clause.techniques.$in.includes(value));
              }
              if (clause.threat_actor) {
                return clause.threat_actor.$in.includes(item.threat_actor);
              }
              if (clause.threat_actors) {
                return Array.isArray(item.threat_actors)
                  && item.threat_actors.some((value) => clause.threat_actors.$in.includes(value));
              }
              return false;
            }));
          }
          return {
            project() { return this; },
            sort() { return this; },
            limit() { return this; },
            async toArray() { return documents; }
          };
        }
      };
    }
  };
  require.cache[mongoPath] = {
    id: mongoPath,
    filename: mongoPath,
    loaded: true,
    exports: { getMongoDb: async () => fakeMongo }
  };

  const { discoverRelationshipGraph } = require('../src/services/correlation');
  const graph = await discoverRelationshipGraph({
    incident: { incident_id: 1, title: 'Root incident', severity: 'HIGH', status: 'OPEN' },
    assets: [{
      ...assetOne,
      software: [{
        software_id: 1,
        name: 'Example Browser',
        vendor: 'Example',
        version: '1.2.3',
        catalog_version: '1.2.3',
        installed_at: '2026-01-01T00:00:00.000Z'
      }],
      vulnerabilities: [{
        vuln_id: 40,
        cve_id: 'CVE-2025-0001',
        cvss_score: 9.8,
        status: 'OPEN',
        normalized_severity: 'CRITICAL',
        matches: [{
          software_id: 1,
          software_name: 'Example Browser',
          vendor: 'Example',
          software_version: '1.2.3',
          installed_version: '1.2.3',
          source: 'VULNERABILITY_SOFTWARE_MATCH',
          match_id: 44,
          match_type: 'EXACT',
          match_status: 'VERIFIED',
          analyst_verified: true,
          version_match: 'MATCHED',
          version_evidence: 'The installed version is affected.',
          evidence: { cpe: 'cpe:2.3:a:example:browser:1.2.3:*:*:*:*:*:*:*' }
        }]
      }]
    }],
    indicators: [indicatorOne],
    threat_actors: [{
      actor_id: postgresActor.actor_id,
      name: postgresActor.name,
      indicator_id: indicatorOne.indicator_id,
      relationship_type: 'ACTOR_ASSOCIATED_WITH_INDICATOR',
      relationship_confidence: 1
    }],
    techniques: [{
      technique_id: 20,
      attack_id: 'T2000',
      name: 'Phishing',
      tactic: 'Initial Access',
      description: 'Technique from PostgreSQL.',
      confidence: 90,
      source: 'PostgreSQL incident technique'
    }],
    threat_intelligence: []
  });
  const expectedPath = [
    'incident:1',
    'asset:1',
    'incident:2',
    'indicator:2',
    'actor:Group%202'
  ];
  assert.ok(graph.paths.some((path) => path.node_ids.join('>') === expectedPath.join('>')));
  assert.ok(graph.edges.some((item) => item.source_system === 'mongodb.threat_indicators'
    && item.provenance.source_type === 'collection'
    && item.provenance.source_name === 'threat_indicators'
    && item.provenance.source_record_id === 'mongo-threat-record-2'));
  assert.ok(graph.edges.some((item) => item.relationship === 'REPORT_CITES_INDICATOR'
    && item.provenance.source_name === 'threat_reports'
    && item.provenance.source_record_id === 'mongo-report-record-2'
    && item.evidence.source === 'Mocked report source'
    && item.evidence.confidence === 92
    && item.evidence.report_evidence === 'Report evidence supports these exact references.'
    && item.provenance.timestamps.published_at === '2026-01-06T00:00:00.000Z'));
  assert.ok(graph.edges.some((item) => item.relationship === 'REPORT_ASSOCIATED_WITH_ACTOR'
    && item.source_record_id === 'mongo-report-record-2'));
  assert.ok(graph.edges.some((item) => item.relationship === 'REPORT_ASSOCIATED_WITH_TECHNIQUE'
    && item.source_record_id === 'mongo-report-record-2'));
  assert.ok(graph.edges.some((item) => item.source_system === 'mongodb.threat_actors'
    && item.provenance.source_record_id === 'mongo-actor-record-2'
    && item.evidence.source === 'Mocked actor intelligence'
    && item.evidence.confidence === 91
    && item.evidence.updated_at === '2026-01-05T00:00:00.000Z'));
  assert.ok(graph.edges.some((item) => item.relationship === 'ACTOR_ASSOCIATED_WITH_TECHNIQUE'
    && item.source_system === 'mongodb.threat_actors'
    && item.target === 'technique:T2000'));
  const reportEdges = graph.edges.filter((item) => item.source_system === 'mongodb.threat_reports');
  assert.ok(reportEdges.length >= 3);
  assert.ok(reportEdges.every((item) => item.confidence_score === 58.8
    && item.confidence_factors.source_reliability === 75
    && item.classification === 'PROBABLE'));
  assert.equal(graph.nodes.filter((item) => item.id === 'actor:Group%202').length, 1);
  assert.equal(graph.nodes.some((item) => item.id === 'actor:Example%20Group'), false);
  assert.equal(graph.nodes.filter((item) => item.id === 'technique:T2000').length, 1);
  assert.ok(graph.nodes.find((item) => item.id === 'technique:T2000').sources.includes('postgres.technique'));
  assert.equal(graph.nodes.filter((item) => item.id === 'indicator:3').length, 1);
  assert.ok(graph.nodes.find((item) => item.id === 'actor:Group%202').sources.includes('postgres.threat_actor'));
  assert.ok(graph.nodes.find((item) => item.id === 'actor:Group%202').sources.includes('mongodb.threat_actors'));
  assert.ok(graph.edges.filter((item) => item.source_system === 'mongodb.threat_reports')
    .every((item) => item.confidence_score >= 0
      && ['VERIFIED', 'PROBABLE', 'UNVERIFIED'].includes(item.classification)
      && item.explanation));
  assert.ok(graph.paths.every((path) => path.hop_count <= 4));
  assert.equal(graph.nodes.some((item) => item.properties.report_id === 'REPORT-BROKEN'), false);
  const expectedRelationships = [
    'INCIDENT_AFFECTS_ASSET',
    'ASSET_HAS_SOFTWARE',
    'SOFTWARE_HAS_VULNERABILITY',
    'INCIDENT_OBSERVED_INDICATOR',
    'INCIDENT_MAPPED_TO_TECHNIQUE',
    'ACTOR_ASSOCIATED_WITH_INDICATOR',
    'INDICATOR_ATTRIBUTED_TO_ACTOR',
    'INDICATOR_ASSOCIATED_WITH_TECHNIQUE',
    'ACTOR_ASSOCIATED_WITH_TECHNIQUE',
    'REPORT_CITES_INDICATOR',
    'REPORT_ASSOCIATED_WITH_ACTOR',
    'REPORT_ASSOCIATED_WITH_TECHNIQUE'
  ];
  for (const relationship of expectedRelationships) {
    assert.ok(graph.edges.some((item) => item.relationship === relationship), `Missing ${relationship} edge.`);
  }
  assert.ok(graph.edges.every((item) => item.relationship
    && item.source_system
    && item.provenance.source_system === item.source_system
    && item.provenance.source_record_id
    && item.explanation
    && Number.isFinite(item.confidence_score)
    && ['VERIFIED', 'PROBABLE', 'UNVERIFIED'].includes(item.classification)));
  const vulnerabilityEdges = graph.edges.filter((item) => (
    item.source_system === 'postgres.vulnerability_software_match'
    && item.provenance.source_record_id === '44'
  ));
  assert.equal(vulnerabilityEdges.length, 1);
  assert.equal(vulnerabilityEdges[0].classification, 'VERIFIED');
  assert.equal(vulnerabilityEdges[0].evidence.asset_id, 1);
  assert.equal(vulnerabilityEdges[0].provenance.source_name, 'vulnerability_software_match');
  assert.equal(graph.edges.find((item) => item.provenance.source_record_id === 'mongo-threat-record-1')
    .provenance.timestamps.first_seen, '2026-01-01T00:00:00.000Z');
}

verifyDatabaseBoundedDiscovery()
  .then(() => console.log('Bounded threat-graph traversal tests passed.'))
  .catch((error) => { console.error(error); process.exitCode = 1; });
