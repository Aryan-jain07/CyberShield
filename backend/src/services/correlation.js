const { query } = require('../db/postgres');
const { getMongoDb } = require('../db/mongo');
const { apiError } = require('../lib/http');
const { classifyInstalledSoftwareMatch } = require('./cpeMatcher');
const { normalizeVulnerabilitySeverity } = require('./vulnerabilitySeverity');
const { createRelationshipGraph, DEFAULT_LIMITS } = require('./relationshipGraph');

const matchStatusRank = { UNVERIFIED: 0, PROBABLE: 1, VERIFIED: 2 };
const MAX_GRAPH_DATABASE_ROWS = 100;
const ATTACK_ID_PATTERN = /^T[0-9]{4}(?:\.[0-9]{3})?$/;

function actorNodeId(name) {
  return `actor:${encodeURIComponent(String(name))}`;
}

function nodeFor(type, entityId, label, properties, source) {
  const definedProperties = Object.fromEntries(
    Object.entries(properties || {}).filter(([, value]) => value !== undefined)
  );
  return {
    id: `${type}:${entityId}`,
    type,
    entity_id: entityId,
    label: String(label || entityId),
    properties: definedProperties,
    sources: source ? [source] : []
  };
}

function addRelationship(graph, sourceNode, targetNode, relationship, sourceSystem, recordId, evidence, sourceRecordId = recordId) {
  return graph.addRelationship(sourceNode, targetNode, {
    id: `${sourceSystem}:${recordId}`,
    source_record_id: sourceRecordId == null ? null : String(sourceRecordId),
    relationship,
    source_system: sourceSystem,
    evidence
  });
}

function boundedGraphRows(graph, rows) {
  if (rows.length > MAX_GRAPH_DATABASE_ROWS) graph.markDatabaseRowsTruncated();
  return rows.slice(0, MAX_GRAPH_DATABASE_ROWS);
}

function incidentNode(row) {
  return nodeFor('incident', row.incident_id, row.title, {
    title: row.title,
    severity: row.severity,
    status: row.status,
    detected_at: row.detected_at
  }, 'postgres.incident');
}

function assetNode(row) {
  return nodeFor('asset', row.asset_id, row.hostname, {
    hostname: row.hostname,
    asset_type: row.asset_type,
    ip_address: row.ip_address,
    criticality: row.criticality
  }, 'postgres.asset');
}

function softwareNode(row) {
  const version = row.catalog_version || row.software_version || row.version;
  return nodeFor('software', row.software_id, `${row.name} ${version || ''}`.trim(), {
    name: row.name,
    vendor: row.vendor,
    version,
    catalog_version: version
  }, 'postgres.software');
}

function vulnerabilityNode(row) {
  return nodeFor('vulnerability', row.vuln_id, row.cve_id, {
    cve_id: row.cve_id,
    cvss_score: row.cvss_score,
    status: row.status,
    normalized_severity: row.normalized_severity
  }, 'postgres.vulnerability');
}

function indicatorNode(row) {
  return nodeFor('indicator', row.indicator_id, row.value, {
    type: row.type,
    value: row.value,
    confidence: row.confidence,
    first_seen: row.first_seen,
    last_seen: row.last_seen
  }, 'postgres.indicator');
}

function actorNode(row, source = 'postgres.threat_actor', sourceRecordId) {
  const properties = { name: row.name };
  if (row.description !== undefined) properties.description = row.description;
  if (row.aliases !== undefined) properties.aliases = row.aliases;
  if (row.motivation !== undefined) properties.motivation = row.motivation;
  if (row.source !== undefined) properties.intelligence_source = row.source;
  if (sourceRecordId) properties.source_record_id = String(sourceRecordId);
  for (const key of ['published_at', 'created_at', 'updated_at', 'first_seen', 'last_seen']) {
    if (row[key] !== undefined) properties[key] = row[key];
  }
  if (row.confidence !== undefined) {
    const confidenceField = source === 'mongodb.threat_actors'
      ? 'threat_actor_confidence'
      : source === 'mongodb.threat_indicators'
        ? 'indicator_intelligence_confidence'
        : 'confidence';
    properties[confidenceField] = row.confidence;
  }
  if (row.actor_id !== undefined) properties.actor_id = row.actor_id;
  return {
    id: actorNodeId(row.name),
    type: 'actor',
    entity_id: row.name,
    label: row.name,
    properties,
    sources: [source]
  };
}

function techniqueNode(row, source = 'postgres.technique') {
  return nodeFor('technique', row.attack_id, row.name || row.attack_id, {
    technique_id: row.technique_id,
    attack_id: row.attack_id,
    name: row.name,
    tactic: row.tactic,
    description: row.description
  }, source);
}

function reportNode(report, sourceRecordId) {
  const identifier = sourceRecordId || report.report_id;
  if (!identifier) return null;
  const label = typeof report.title === 'string' && report.title.trim()
    ? report.title
    : typeof report.report_id === 'string' && report.report_id.trim()
      ? report.report_id
      : identifier;
  return nodeFor('report', encodeURIComponent(String(identifier)),
    label, {
      report_id: report.report_id,
      source_record_id: String(identifier),
      title: report.title,
      source: report.source,
      confidence: report.confidence,
      severity: report.severity,
      published_at: report.published_at,
      first_seen: report.first_seen,
      last_seen: report.last_seen,
      created_at: report.created_at,
      updated_at: report.updated_at,
      summary: report.summary
    }, 'mongodb.threat_reports');
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function mongoRecordId(document, fallback) {
  if (document && document._id !== undefined && document._id !== null) return String(document._id);
  if (typeof fallback === 'string' && fallback.trim()) return fallback;
  if (typeof fallback === 'number' && Number.isFinite(fallback)) return String(fallback);
  return null;
}

function actorName(value) {
  const name = typeof value === 'string'
    ? value
    : isRecord(value) && typeof value.name === 'string'
      ? value.name
      : '';
  return name.trim() ? name : null;
}

function boundedMongoArray(graph, value) {
  if (!Array.isArray(value)) return [];
  if (value.length > MAX_GRAPH_DATABASE_ROWS) graph.markDatabaseRowsTruncated();
  return value.slice(0, MAX_GRAPH_DATABASE_ROWS);
}

function indicatorReferences(graph, report) {
  const references = boundedMongoArray(graph, report.indicators).map((reference) => {
    if (typeof reference === 'string') return reference.trim() ? { value: reference } : null;
    if (!isRecord(reference)) return null;
    const value = typeof reference.value === 'string'
      ? reference.value
      : typeof reference.indicator === 'string'
        ? reference.indicator
        : '';
    const type = typeof reference.type === 'string' && reference.type.trim()
      ? reference.type
      : undefined;
    return value.trim() ? { value, type } : null;
  }).filter((reference) => reference && reference.value);
  const unique = new Map();
  for (const reference of references) {
    if (!unique.has(reference.value)) unique.set(reference.value, reference);
  }
  return [...unique.values()].sort((left, right) => left.value.localeCompare(right.value));
}

function techniqueReferences(graph, values) {
  const references = boundedMongoArray(graph, values).map((value) => {
    const attackId = typeof value === 'string'
      ? value
      : isRecord(value) && typeof value.attack_id === 'string'
        ? value.attack_id
        : '';
    return ATTACK_ID_PATTERN.test(attackId) ? attackId : null;
  }).filter(Boolean);
  return [...new Set(references)].sort();
}

function reportActorReferences(graph, report) {
  const candidates = [
    report.threat_actor,
    ...boundedMongoArray(graph, report.threat_actors),
    ...boundedMongoArray(graph, report.actors)
  ];
  return [...new Set(candidates.map(actorName).filter(Boolean))].sort();
}

function externalIndicatorNode(reference) {
  return {
    id: `indicator:report-reference:${encodeURIComponent(reference.value)}`,
    type: 'indicator',
    entity_id: `report-reference:${reference.value}`,
    label: reference.value,
    properties: { value: reference.value, type: reference.type || 'UNKNOWN' },
    sources: ['mongodb.threat_reports']
  };
}

function reportRelationshipEvidence(report, sourceRecordId, referenceField, reference) {
  return {
    report_id: report.report_id,
    report_title: report.title,
    source_record_id: sourceRecordId,
    source: report.source,
    confidence: report.confidence,
    published_at: report.published_at,
    first_seen: report.first_seen,
    last_seen: report.last_seen,
    created_at: report.created_at,
    updated_at: report.updated_at,
    [referenceField]: reference,
    report_evidence: report.evidence || report.summary
  };
}

function seedRelationshipGraph(graph, investigation) {
  const root = incidentNode(investigation.incident);
  graph.addNode(root);

  const indicatorsById = new Map();
  for (const indicator of boundedGraphRows(graph, [...investigation.indicators]
    .sort((a, b) => a.indicator_id - b.indicator_id))) {
    const node = indicatorNode(indicator);
    indicatorsById.set(indicator.indicator_id, node);
    addRelationship(graph, root, node, 'INCIDENT_OBSERVED_INDICATOR', 'postgres.incident_indicator',
      `${investigation.incident.incident_id}:${indicator.indicator_id}`, {
        observed_at: indicator.observed_at,
        observation_context: indicator.observation_context
      });
  }

  for (const technique of boundedGraphRows(graph, [...investigation.techniques]
    .sort((a, b) => a.attack_id.localeCompare(b.attack_id)))) {
    const node = techniqueNode(technique);
    addRelationship(graph, root, node, 'INCIDENT_MAPPED_TO_TECHNIQUE', 'postgres.incident_technique',
      `${investigation.incident.incident_id}:${technique.technique_id}`, {
        confidence: technique.confidence,
        source: technique.source
      });
  }

  for (const asset of boundedGraphRows(graph, [...investigation.assets].sort((a, b) => a.asset_id - b.asset_id))) {
    const assetEntity = assetNode(asset);
    addRelationship(graph, root, assetEntity, 'INCIDENT_AFFECTS_ASSET', 'postgres.incident_asset',
      `${investigation.incident.incident_id}:${asset.asset_id}`, {
        impact_type: asset.impact_type,
        affected_at: asset.affected_at
      });

    for (const software of boundedGraphRows(graph, [...(asset.software || [])]
      .sort((a, b) => a.software_id - b.software_id))) {
      const softwareEntity = softwareNode(software);
      addRelationship(graph, assetEntity, softwareEntity, 'ASSET_HAS_SOFTWARE', 'postgres.asset_software',
        `${asset.asset_id}:${software.software_id}`, {
          installed_version: software.version,
          installed_at: software.installed_at
        });
    }

    for (const vulnerability of boundedGraphRows(graph, [...(asset.vulnerabilities || [])]
      .sort((a, b) => a.cve_id.localeCompare(b.cve_id)))) {
      const vulnerabilityEntity = vulnerabilityNode(vulnerability);
      for (const match of boundedGraphRows(graph, [...(vulnerability.matches || [])].sort((a, b) => (
        a.software_id - b.software_id || String(a.source).localeCompare(String(b.source))
      )))) {
        const softwareEntity = softwareNode({
          software_id: match.software_id,
          name: match.software_name,
          vendor: match.vendor,
          version: match.installed_version,
          catalog_version: match.software_version
        });
        const sourceSystem = match.source === 'SOFTWARE_VULN'
          ? 'postgres.software_vuln'
          : 'postgres.vulnerability_software_match';
        const sourceRecordId = match.match_id ?? `${match.software_id}:${vulnerability.vuln_id}`;
        const recordId = `${asset.asset_id}:${sourceRecordId}`;
        addRelationship(graph, softwareEntity, vulnerabilityEntity, 'SOFTWARE_HAS_VULNERABILITY',
          sourceSystem, recordId, {
            asset_id: asset.asset_id,
            match_type: match.match_type,
            match_status: match.match_status,
            analyst_verified: match.analyst_verified,
            version_match: match.version_match,
            version_evidence: match.version_evidence,
            installed_version: match.installed_version,
            evidence: match.evidence
          }, sourceRecordId);
      }
    }
  }

  for (const actor of boundedGraphRows(graph, [...investigation.threat_actors].sort((a, b) => (
    a.actor_id - b.actor_id || a.indicator_id - b.indicator_id
  )))) {
    const indicator = indicatorsById.get(actor.indicator_id);
    if (!indicator) continue;
    addRelationship(graph, actorNode(actor), indicatorNode(indicator),
      actor.relationship_type || 'ACTOR_ASSOCIATED_WITH_INDICATOR', 'postgres.actor_indicator',
      `${actor.actor_id}:${actor.indicator_id}`, {
        relationship_type: actor.relationship_type,
        confidence: actor.relationship_confidence
      });
  }

  return root;
}

function buildAssetVulnerabilities(rows) {
  const grouped = new Map();
  for (const row of rows) {
    const key = `${row.asset_id}:${row.vuln_id}`;
    if (!grouped.has(key)) {
      grouped.set(key, {
        asset_id: row.asset_id,
        vulnerability: {
          vuln_id: row.vuln_id,
          cve_id: row.cve_id,
          cvss_score: row.cvss_score,
          status: row.status,
          normalized_severity: normalizeVulnerabilitySeverity({
            severity: row.source_severity,
            cvssMetrics: row.cvss_metrics,
            cvssScore: row.cvss_score
          })
        },
        matches: [],
        versionMismatches: new Set()
      });
    }

    const group = grouped.get(key);
    const match = classifyInstalledSoftwareMatch({
      source: row.match_source,
      matchType: row.match_type,
      analystVerified: row.analyst_verified,
      installedVersion: row.installed_version,
      softwareVersion: row.software_version,
      evidence: row.match_evidence
    });
    if (!match.eligible) {
      group.versionMismatches.add(row.software_id);
      continue;
    }
    group.matches.push({
      software_id: row.software_id,
      software_name: row.software_name,
      vendor: row.vendor,
      software_version: row.software_version,
      installed_version: row.installed_version,
      source: row.match_source,
      match_id: row.match_id,
      match_type: match.match_type,
      match_status: match.match_status,
      analyst_verified: Boolean(row.analyst_verified),
      version_match: match.version_match,
      version_evidence: match.version_evidence,
      evidence: row.match_evidence
    });
  }

  const byAsset = new Map();
  for (const group of grouped.values()) {
    const matches = group.matches.filter((match) => (
      !(match.source === 'SOFTWARE_VULN' && group.versionMismatches.has(match.software_id))
    ));
    if (!matches.length) continue;

    matches.sort((left, right) => (
      matchStatusRank[right.match_status] - matchStatusRank[left.match_status]
      || left.software_id - right.software_id
      || left.source.localeCompare(right.source)
    ));
    const strongest = matches[0];
    const vulnerability = {
      ...group.vulnerability,
      match_status: strongest.match_status,
      match_type: strongest.match_type,
      analyst_verified: matches.some((match) => match.analyst_verified),
      version_match: strongest.version_match,
      matches
    };
    const vulnerabilities = byAsset.get(group.asset_id) || [];
    vulnerabilities.push(vulnerability);
    byAsset.set(group.asset_id, vulnerabilities);
  }
  for (const vulnerabilities of byAsset.values()) {
    vulnerabilities.sort((left, right) => left.cve_id.localeCompare(right.cve_id));
  }
  return byAsset;
}

function frontierValues(frontier, type) {
  return frontier.filter((node) => node.type === type).map((node) => node.entity_id);
}

async function graphQuery(graph, task, ids) {
  const result = await query(task, [ids, MAX_GRAPH_DATABASE_ROWS + 1]);
  if (result.rows.length > MAX_GRAPH_DATABASE_ROWS) graph.markDatabaseRowsTruncated();
  return result.rows.slice(0, MAX_GRAPH_DATABASE_ROWS);
}

function incidentAssetEdge(graph, row) {
  addRelationship(graph, incidentNode(row), assetNode(row), 'INCIDENT_AFFECTS_ASSET',
    'postgres.incident_asset', `${row.incident_id}:${row.asset_id}`, {
      impact_type: row.impact_type,
      affected_at: row.affected_at
    });
}

function incidentIndicatorEdge(graph, row) {
  addRelationship(graph, incidentNode(row), indicatorNode(row), 'INCIDENT_OBSERVED_INDICATOR',
    'postgres.incident_indicator', `${row.incident_id}:${row.indicator_id}`, {
      observed_at: row.observed_at,
      observation_context: row.observation_context
    });
}

function incidentTechniqueEdge(graph, row) {
  addRelationship(graph, incidentNode(row), techniqueNode(row), 'INCIDENT_MAPPED_TO_TECHNIQUE',
    'postgres.incident_technique', `${row.incident_id}:${row.technique_id}`, {
      confidence: row.confidence,
      source: row.source
    });
}

function assetSoftwareEdge(graph, row) {
  addRelationship(graph, assetNode(row), softwareNode(row), 'ASSET_HAS_SOFTWARE',
    'postgres.asset_software', `${row.asset_id}:${row.software_id}`, {
      installed_version: row.installed_version,
      installed_at: row.installed_at
    });
}

function softwareVulnerabilityEdge(graph, row) {
  const vulnerability = {
    ...row,
    normalized_severity: normalizeVulnerabilitySeverity({
      severity: row.source_severity,
      cvssMetrics: row.cvss_metrics,
      cvssScore: row.cvss_score
    })
  };
  const isMatchTable = row.match_id !== undefined && row.match_id !== null;
  const source = softwareNode(row);
  const target = vulnerabilityNode(vulnerability);
  const sourceSystem = isMatchTable
    ? 'postgres.vulnerability_software_match'
    : 'postgres.software_vuln';
  const sourceRecordId = isMatchTable
    ? row.match_id
    : `${row.software_id}:${row.vuln_id}`;
  if (graph.hasRelationship(source.id, target.id, 'SOFTWARE_HAS_VULNERABILITY',
    sourceSystem, sourceRecordId)) return;
  addRelationship(graph, source, target,
    'SOFTWARE_HAS_VULNERABILITY',
    sourceSystem,
    sourceRecordId,
    isMatchTable
      ? {
          match_type: row.match_type,
          analyst_verified: row.analyst_verified,
          match_status: 'UNVERIFIED',
          installation_version_checked: false,
          evidence: row.match_evidence
        }
      : {
          software_version: row.version,
          match_type: 'SOFTWARE_VULN',
          match_status: 'UNVERIFIED',
          installation_version_checked: false,
          evidence: {
            reason: 'Software-level association; installation applicability requires a matching installed version.'
          }
        }, sourceRecordId);
}

function indicatorActorEdge(graph, row) {
  addRelationship(graph, actorNode(row), indicatorNode(row),
    row.relationship_type || 'ACTOR_ASSOCIATED_WITH_INDICATOR',
    'postgres.actor_indicator', `${row.actor_id}:${row.indicator_id}`, {
      relationship_type: row.relationship_type,
      confidence: row.relationship_confidence
    });
}

async function enrichPostgresEntities(graph, actorNames, attackIds) {
  const actorsToResolve = boundedGraphRows(graph, [...new Set(actorNames)].sort());
  const techniquesToResolve = boundedGraphRows(graph, [...new Set(attackIds)].sort());
  const tasks = [];
  if (actorsToResolve.length) {
    tasks.push(graphQuery(graph, `SELECT actor_id,name,description,confidence
      FROM threat_actor WHERE name=ANY($1::TEXT[]) ORDER BY name,actor_id LIMIT $2`, actorsToResolve));
  } else {
    tasks.push(Promise.resolve([]));
  }
  if (techniquesToResolve.length) {
    tasks.push(graphQuery(graph, `SELECT technique_id,attack_id,name,tactic,description
      FROM technique WHERE attack_id=ANY($1::VARCHAR[]) ORDER BY attack_id,technique_id LIMIT $2`,
    techniquesToResolve));
  } else {
    tasks.push(Promise.resolve([]));
  }
  const [actorRows, techniqueRows] = await Promise.all(tasks);
  for (const row of actorRows) graph.addNode(actorNode(row));
  for (const row of techniqueRows) graph.addNode(techniqueNode(row));
}

async function addThreatReportRelationships(graph, documents, frontier) {
  const reports = (Array.isArray(documents) ? documents : [])
    .filter(isRecord)
    .map((document) => {
      const sourceRecordId = mongoRecordId(document, document.report_id);
      return sourceRecordId ? { document, sourceRecordId, node: reportNode(document, sourceRecordId) } : null;
    })
    .filter(Boolean);
  const references = reports.map(({ document }) => ({
    indicators: indicatorReferences(graph, document),
    actors: reportActorReferences(graph, document),
    techniques: techniqueReferences(graph, document.techniques)
  }));
  const indicatorValues = boundedGraphRows(graph, [...new Set(
    references.flatMap(({ indicators }) => indicators.map(({ value }) => value))
  )].sort());
  const indicatorLookup = indicatorValues.length
    ? await query(`SELECT indicator_id,type,value,confidence,first_seen,last_seen
      FROM indicator WHERE type IN ('IP','DOMAIN','URL','HASH','EMAIL')
        AND value=ANY($1::TEXT[]) ORDER BY value,indicator_id LIMIT $2`,
    [indicatorValues, MAX_GRAPH_DATABASE_ROWS + 1])
    : { rows: [] };
  const indicatorLookupTruncated = indicatorLookup.rows.length > MAX_GRAPH_DATABASE_ROWS;
  if (indicatorLookupTruncated) graph.markDatabaseRowsTruncated();
  const indicatorRows = indicatorLookup.rows.slice(0, MAX_GRAPH_DATABASE_ROWS);
  const indicatorsByValue = new Map();
  for (const row of indicatorRows) {
    const matches = indicatorsByValue.get(row.value) || [];
    const node = indicatorNode(row);
    matches.push(node);
    indicatorsByValue.set(row.value, matches);
  }
  const connectedActorNames = new Set();
  const connectedAttackIds = new Set();
  const frontierIds = new Set(frontier.map((node) => node.id));
  reports.forEach(({ document, sourceRecordId, node: report }, index) => {
    const { indicators, actors, techniques } = references[index];
    const candidates = [];
    for (const reference of indicators) {
      const resolvedIndicators = indicatorsByValue.get(reference.value);
      const targets = resolvedIndicators && resolvedIndicators.length
        ? resolvedIndicators
        : indicatorLookupTruncated
          ? []
          : [externalIndicatorNode(reference)];
      for (const indicator of targets) {
        candidates.push({
          target: indicator,
          relationship: 'REPORT_CITES_INDICATOR',
          recordId: `${sourceRecordId}:indicator:${indicator.id}`,
          evidence: reportRelationshipEvidence(document, sourceRecordId, 'indicator_reference', reference.value)
        });
      }
    }
    for (const name of actors) {
      candidates.push({
        target: actorNode({ name }, 'mongodb.threat_reports'),
        relationship: 'REPORT_ASSOCIATED_WITH_ACTOR',
        recordId: `${sourceRecordId}:actor:${name}`,
        evidence: reportRelationshipEvidence(document, sourceRecordId, 'actor_reference', name)
      });
    }
    for (const attackId of techniques) {
      candidates.push({
        target: techniqueNode({ attack_id: attackId, name: attackId }, 'mongodb.threat_reports'),
        relationship: 'REPORT_ASSOCIATED_WITH_TECHNIQUE',
        recordId: `${sourceRecordId}:technique:${attackId}`,
        evidence: reportRelationshipEvidence(document, sourceRecordId, 'technique_reference', attackId)
      });
    }
    const anchors = candidates.filter(({ target }) => frontierIds.has(target.id))
      .sort((left, right) => left.target.id.localeCompare(right.target.id)
        || left.relationship.localeCompare(right.relationship)
        || left.recordId.localeCompare(right.recordId));
    if (!anchors.length) return;
    const addCandidate = ({ target, relationship, recordId, evidence }) => {
      return addRelationship(graph, report, target, relationship, 'mongodb.threat_reports',
        recordId, evidence, sourceRecordId);
    };
    for (const candidate of anchors) {
      if (addCandidate(candidate)) {
        if (candidate.relationship === 'REPORT_ASSOCIATED_WITH_ACTOR') {
          connectedActorNames.add(candidate.target.entity_id);
        }
        if (candidate.relationship === 'REPORT_ASSOCIATED_WITH_TECHNIQUE') {
          connectedAttackIds.add(candidate.target.entity_id);
        }
      }
    }
    if ((graph.getDistances().get(report.id) ?? DEFAULT_LIMITS.max_depth) < DEFAULT_LIMITS.max_depth) {
      for (const candidate of candidates) {
        if (!frontierIds.has(candidate.target.id) && addCandidate(candidate)) {
          if (candidate.relationship === 'REPORT_ASSOCIATED_WITH_ACTOR') {
            connectedActorNames.add(candidate.target.entity_id);
          }
          if (candidate.relationship === 'REPORT_ASSOCIATED_WITH_TECHNIQUE') {
            connectedAttackIds.add(candidate.target.entity_id);
          }
        }
      }
    }
  });
  return {
    actorNames: [...connectedActorNames],
    attackIds: [...connectedAttackIds]
  };
}

async function expandGraphFrontier(graph, frontier) {
  const incidents = frontierValues(frontier, 'incident');
  const assets = frontierValues(frontier, 'asset');
  const software = frontierValues(frontier, 'software');
  const vulnerabilities = frontierValues(frontier, 'vulnerability');
  const indicatorNodes = frontier.filter((node) => node.type === 'indicator');
  const indicators = indicatorNodes.map((node) => node.entity_id)
    .filter((id) => Number.isSafeInteger(id));
  const indicatorValues = indicatorNodes.map((node) => node.properties.value)
    .filter((value) => typeof value === 'string' && value.length > 0);
  const actors = frontierValues(frontier, 'actor');
  const techniques = frontierValues(frontier, 'technique');
  const mongoActorNames = new Set(actors.filter((name) => typeof name === 'string' && name.trim()));
  const mongoAttackIds = new Set(techniques.filter((attackId) => (
    typeof attackId === 'string' && ATTACK_ID_PATTERN.test(attackId)
  )));
  const tasks = [];
  const queueQuery = (kind, ids, sql) => {
    if (ids.length) tasks.push(graphQuery(graph, sql, ids).then((rows) => ({ kind, rows })));
  };

  queueQuery('incident_assets', incidents, `SELECT i.incident_id,i.title,i.severity,i.status,i.detected_at,
      ia.asset_id,a.hostname,a.asset_type,a.ip_address,a.criticality,ia.impact_type,ia.affected_at
    FROM incident_asset ia JOIN incident i ON i.incident_id=ia.incident_id
    JOIN asset a ON a.asset_id=ia.asset_id
    WHERE i.incident_id=ANY($1::INTEGER[])
    ORDER BY i.incident_id,ia.asset_id LIMIT $2`);
  queueQuery('incident_indicators', incidents, `SELECT i.incident_id,i.title,i.severity,i.status,i.detected_at,
      ind.indicator_id,ind.type,ind.value,ind.confidence,ind.first_seen,ind.last_seen,
      ii.observed_at,ii.observation_context
    FROM incident_indicator ii JOIN incident i ON i.incident_id=ii.incident_id
    JOIN indicator ind ON ind.indicator_id=ii.indicator_id
    WHERE i.incident_id=ANY($1::INTEGER[])
    ORDER BY i.incident_id,ind.indicator_id LIMIT $2`);
  queueQuery('incident_techniques', incidents, `SELECT i.incident_id,i.title,i.severity,i.status,i.detected_at,
      t.technique_id,t.attack_id,t.name,t.tactic,t.description,it.confidence,it.source
    FROM incident_technique it JOIN incident i ON i.incident_id=it.incident_id
    JOIN technique t ON t.technique_id=it.technique_id
    WHERE i.incident_id=ANY($1::INTEGER[])
    ORDER BY i.incident_id,t.attack_id LIMIT $2`);
  queueQuery('asset_software', assets, `SELECT a.asset_id,a.hostname,a.asset_type,a.ip_address,a.criticality,
      aws.software_id,s.name,s.vendor,s.version,aws.installed_version,aws.installed_at
    FROM asset_software aws JOIN asset a ON a.asset_id=aws.asset_id
    JOIN software s ON s.software_id=aws.software_id
    WHERE a.asset_id=ANY($1::INTEGER[])
    ORDER BY a.asset_id,s.software_id LIMIT $2`);
  queueQuery('asset_incidents', assets, `SELECT i.incident_id,i.title,i.severity,i.status,i.detected_at,
      ia.asset_id,a.hostname,a.asset_type,a.ip_address,a.criticality,ia.impact_type,ia.affected_at
    FROM incident_asset ia JOIN incident i ON i.incident_id=ia.incident_id
    JOIN asset a ON a.asset_id=ia.asset_id
    WHERE ia.asset_id=ANY($1::INTEGER[])
    ORDER BY ia.asset_id,i.incident_id LIMIT $2`);
  queueQuery('software_assets', software, `SELECT a.asset_id,a.hostname,a.asset_type,a.ip_address,a.criticality,
      aws.software_id,s.name,s.vendor,s.version,aws.installed_version,aws.installed_at
    FROM asset_software aws JOIN asset a ON a.asset_id=aws.asset_id
    JOIN software s ON s.software_id=aws.software_id
    WHERE aws.software_id=ANY($1::INTEGER[])
    ORDER BY aws.software_id,a.asset_id LIMIT $2`);
  queueQuery('software_vulnerabilities', software, `SELECT s.software_id,s.name,s.vendor,s.version,
      v.vuln_id,v.cve_id,v.cvss_score,v.status,vi.severity AS source_severity,vi.cvss_metrics,
      NULL::BIGINT AS match_id,NULL::VARCHAR AS match_type,FALSE AS analyst_verified,
      NULL::JSONB AS match_evidence
    FROM software_vuln sv JOIN software s ON s.software_id=sv.software_id
    JOIN vulnerability v ON v.vuln_id=sv.vuln_id
    LEFT JOIN vulnerability_intelligence vi ON vi.vuln_id=v.vuln_id
    WHERE s.software_id=ANY($1::INTEGER[])
    ORDER BY s.software_id,v.vuln_id LIMIT $2`);
  queueQuery('software_vulnerability_matches', software, `SELECT s.software_id,s.name,s.vendor,s.version,
      v.vuln_id,v.cve_id,v.cvss_score,v.status,vi.severity AS source_severity,vi.cvss_metrics,
      vm.match_id,vm.match_type,vm.analyst_verified,vm.evidence AS match_evidence
    FROM vulnerability_software_match vm JOIN software s ON s.software_id=vm.software_id
    JOIN vulnerability_intelligence vi ON vi.intelligence_id=vm.intelligence_id
    JOIN vulnerability v ON v.vuln_id=vi.vuln_id
    WHERE s.software_id=ANY($1::INTEGER[]) AND vm.match_type IN ('EXACT','PROBABLE')
    ORDER BY s.software_id,v.vuln_id LIMIT $2`);
  queueQuery('vulnerability_software', vulnerabilities, `SELECT s.software_id,s.name,s.vendor,s.version,
      v.vuln_id,v.cve_id,v.cvss_score,v.status,vi.severity AS source_severity,vi.cvss_metrics,
      NULL::BIGINT AS match_id,NULL::VARCHAR AS match_type,FALSE AS analyst_verified,
      NULL::JSONB AS match_evidence
    FROM software_vuln sv JOIN software s ON s.software_id=sv.software_id
    JOIN vulnerability v ON v.vuln_id=sv.vuln_id
    LEFT JOIN vulnerability_intelligence vi ON vi.vuln_id=v.vuln_id
    WHERE v.vuln_id=ANY($1::INTEGER[])
    ORDER BY v.vuln_id,s.software_id LIMIT $2`);
  queueQuery('vulnerability_software_matches', vulnerabilities, `SELECT s.software_id,s.name,s.vendor,s.version,
      v.vuln_id,v.cve_id,v.cvss_score,v.status,vi.severity AS source_severity,vi.cvss_metrics,
      vm.match_id,vm.match_type,vm.analyst_verified,vm.evidence AS match_evidence
    FROM vulnerability_software_match vm JOIN software s ON s.software_id=vm.software_id
    JOIN vulnerability_intelligence vi ON vi.intelligence_id=vm.intelligence_id
    JOIN vulnerability v ON v.vuln_id=vi.vuln_id
    WHERE v.vuln_id=ANY($1::INTEGER[]) AND vm.match_type IN ('EXACT','PROBABLE')
    ORDER BY v.vuln_id,s.software_id LIMIT $2`);
  queueQuery('indicator_incidents', indicators, `SELECT i.incident_id,i.title,i.severity,i.status,i.detected_at,
      ind.indicator_id,ind.type,ind.value,ind.confidence,ind.first_seen,ind.last_seen,
      ii.observed_at,ii.observation_context
    FROM incident_indicator ii JOIN incident i ON i.incident_id=ii.incident_id
    JOIN indicator ind ON ind.indicator_id=ii.indicator_id
    WHERE ind.indicator_id=ANY($1::INTEGER[])
    ORDER BY ind.indicator_id,i.incident_id LIMIT $2`);
  queueQuery('indicator_actors', indicators, `SELECT ta.actor_id,ta.name,ta.confidence,ind.indicator_id,
      ai.relationship_type,ai.confidence AS relationship_confidence
    FROM actor_indicator ai JOIN threat_actor ta ON ta.actor_id=ai.actor_id
    JOIN indicator ind ON ind.indicator_id=ai.indicator_id
    WHERE ind.indicator_id=ANY($1::INTEGER[])
    ORDER BY ind.indicator_id,ta.actor_id LIMIT $2`);
  queueQuery('actor_indicators', actors, `SELECT ta.actor_id,ta.name,ta.confidence,ind.indicator_id,ind.type,
      ind.value,ind.confidence AS indicator_confidence,ind.first_seen,ind.last_seen,
      ai.relationship_type,ai.confidence AS relationship_confidence
    FROM actor_indicator ai JOIN threat_actor ta ON ta.actor_id=ai.actor_id
    JOIN indicator ind ON ind.indicator_id=ai.indicator_id
    WHERE ta.name=ANY($1::TEXT[])
    ORDER BY ta.name,ind.indicator_id LIMIT $2`);
  queueQuery('technique_incidents', techniques, `SELECT i.incident_id,i.title,i.severity,i.status,i.detected_at,
      t.technique_id,t.attack_id,t.name,t.tactic,t.description,it.confidence,it.source
    FROM incident_technique it JOIN incident i ON i.incident_id=it.incident_id
    JOIN technique t ON t.technique_id=it.technique_id
    WHERE t.attack_id=ANY($1::VARCHAR[])
    ORDER BY t.attack_id,i.incident_id LIMIT $2`);

  const results = await Promise.all(tasks);
  for (const { kind, rows } of results) {
    for (const row of rows) {
      switch (kind) {
        case 'incident_assets':
        case 'asset_incidents':
          incidentAssetEdge(graph, row);
          break;
        case 'incident_indicators':
        case 'indicator_incidents':
          incidentIndicatorEdge(graph, row);
          break;
        case 'incident_techniques':
        case 'technique_incidents':
          incidentTechniqueEdge(graph, row);
          break;
        case 'asset_software':
        case 'software_assets':
          assetSoftwareEdge(graph, row);
          break;
        case 'software_vulnerabilities':
        case 'software_vulnerability_matches':
        case 'vulnerability_software':
        case 'vulnerability_software_matches':
          softwareVulnerabilityEdge(graph, row);
          break;
        case 'indicator_actors':
        case 'actor_indicators':
          indicatorActorEdge(graph, row);
          break;
        default:
          break;
      }
    }
  }

  if (indicatorNodes.length) {
    const database = await getMongoDb();
    const documents = await database.collection('threat_indicators')
      .find({ indicator: { $in: indicatorValues } })
      .project({
        _id: 1, indicator: 1, threat_actor: 1, techniques: 1,
        type: 1, malicious: 1, confidence: 1, tags: 1,
        source: 1, first_seen: 1, last_seen: 1, published_at: 1, created_at: 1,
        updated_at: 1, evidence: 1
      })
      .sort({ indicator: 1, _id: 1 })
      .limit(MAX_GRAPH_DATABASE_ROWS + 1)
      .toArray();
    if (documents.length > MAX_GRAPH_DATABASE_ROWS) graph.markDatabaseRowsTruncated();
    for (const document of documents.slice(0, MAX_GRAPH_DATABASE_ROWS)) {
      if (!isRecord(document) || typeof document.indicator !== 'string' || !document.indicator.trim()) continue;
      const indicators = indicatorNodes.filter((node) => node.properties.value === document.indicator
        && (!document.type || !node.properties.type || node.properties.type === 'UNKNOWN'
          || node.properties.type === document.type));
      if (!indicators.length) continue;
      const sourceRecordId = mongoRecordId(document, `indicator:${document.indicator}`);
      const threatActor = actorName(document.threat_actor);
      const attackIds = techniqueReferences(graph, document.techniques);
      const tags = Array.isArray(document.tags)
        ? boundedMongoArray(graph, document.tags)
        : document.tags;
      const evidence = {
        indicator: document.indicator,
        source: document.source,
        confidence: document.confidence,
        malicious: document.malicious,
        tags,
        first_seen: document.first_seen,
        last_seen: document.last_seen,
        published_at: document.published_at,
        created_at: document.created_at,
        updated_at: document.updated_at,
        intelligence_evidence: document.evidence
      };
      for (const indicator of indicators) {
        if (threatActor) {
          if (addRelationship(graph, indicator,
            actorNode({ name: threatActor, confidence: document.confidence }, 'mongodb.threat_indicators'),
            'INDICATOR_ATTRIBUTED_TO_ACTOR', 'mongodb.threat_indicators',
            `${sourceRecordId}:actor:${indicator.id}`, evidence, sourceRecordId)) {
            mongoActorNames.add(threatActor);
          }
        }
        for (const attackId of attackIds) {
          if (addRelationship(graph, indicator,
            techniqueNode({ attack_id: attackId, name: attackId }, 'mongodb.threat_indicators'),
            'INDICATOR_ASSOCIATED_WITH_TECHNIQUE', 'mongodb.threat_indicators',
            `${sourceRecordId}:technique:${indicator.id}:${attackId}`,
            { ...evidence, attack_id: attackId }, sourceRecordId)) {
            mongoAttackIds.add(attackId);
          }
        }
      }
    }
  }

  const actorClauses = [];
  if (actors.length) actorClauses.push({ name: { $in: actors } });
  if (techniques.length) {
    actorClauses.push({ techniques: { $in: techniques } });
    actorClauses.push({ 'techniques.attack_id': { $in: techniques } });
  }
  if (actorClauses.length) {
    const database = await getMongoDb();
    const documents = await database.collection('threat_actors')
      .find({ $or: actorClauses })
      .project({
        _id: 1, name: 1, techniques: 1,
        confidence: 1, source: 1, aliases: 1,
        motivation: 1, published_at: 1, first_seen: 1, last_seen: 1,
        created_at: 1, updated_at: 1, evidence: 1
      })
      .sort({ name: 1, _id: 1 })
      .limit(MAX_GRAPH_DATABASE_ROWS + 1)
      .toArray();
    if (documents.length > MAX_GRAPH_DATABASE_ROWS) graph.markDatabaseRowsTruncated();
    const currentTechniqueIds = new Set(frontier
      .filter((node) => node.type === 'technique')
      .map((node) => node.id));
    for (const document of documents.slice(0, MAX_GRAPH_DATABASE_ROWS)) {
      if (!isRecord(document)) continue;
      const name = actorName(document.name);
      if (!name) continue;
      const sourceRecordId = mongoRecordId(document, `actor:${name}`);
      const attackIds = techniqueReferences(graph, document.techniques);
      const aliases = Array.isArray(document.aliases)
        ? boundedMongoArray(graph, document.aliases)
        : undefined;
      const hasCurrentActor = actors.includes(name);
      const hasCurrentTechnique = attackIds.some((attackId) => currentTechniqueIds.has(`technique:${attackId}`));
      if (!hasCurrentActor && !hasCurrentTechnique) continue;
      const mongoActor = actorNode({
        name,
        confidence: document.confidence,
        source: document.source,
        aliases,
        motivation: document.motivation,
        published_at: document.published_at,
        first_seen: document.first_seen,
        last_seen: document.last_seen,
        created_at: document.created_at,
        updated_at: document.updated_at
      }, 'mongodb.threat_actors', sourceRecordId);
      if (hasCurrentActor) {
        graph.addNode(mongoActor);
        mongoActorNames.add(name);
      }
      for (const attackId of attackIds) {
        if (addRelationship(graph,
          mongoActor,
          techniqueNode({ attack_id: attackId, name: attackId }, 'mongodb.threat_actors'),
          'ACTOR_ASSOCIATED_WITH_TECHNIQUE', 'mongodb.threat_actors',
          `${sourceRecordId}:technique:${attackId}`, {
            actor: name,
            confidence: document.confidence,
            source: document.source,
            aliases,
            motivation: document.motivation,
            attack_id: attackId,
            published_at: document.published_at,
            first_seen: document.first_seen,
            last_seen: document.last_seen,
            created_at: document.created_at,
            updated_at: document.updated_at,
            actor_evidence: document.evidence
          }, sourceRecordId)) {
          mongoActorNames.add(name);
          mongoAttackIds.add(attackId);
        }
      }
    }
  }

  const reportClauses = [];
  if (indicatorValues.length) {
    reportClauses.push({ indicators: { $in: indicatorValues } });
    reportClauses.push({ 'indicators.value': { $in: indicatorValues } });
    reportClauses.push({ 'indicators.indicator': { $in: indicatorValues } });
  }
  const reportActors = [...mongoActorNames].sort();
  if (reportActors.length) {
    reportClauses.push({ threat_actor: { $in: reportActors } });
    reportClauses.push({ 'threat_actor.name': { $in: reportActors } });
    reportClauses.push({ threat_actors: { $in: reportActors } });
    reportClauses.push({ actors: { $in: reportActors } });
    reportClauses.push({ 'threat_actors.name': { $in: reportActors } });
    reportClauses.push({ 'actors.name': { $in: reportActors } });
  }
  const reportTechniques = [...mongoAttackIds].sort();
  if (reportTechniques.length) {
    reportClauses.push({ techniques: { $in: reportTechniques } });
    reportClauses.push({ 'techniques.attack_id': { $in: reportTechniques } });
  }
  if (reportClauses.length) {
    const database = await getMongoDb();
    const reports = await database.collection('threat_reports')
      .find({ $or: reportClauses })
      .project({
        _id: 1, report_id: 1, title: 1, published_at: 1, created_at: 1,
        updated_at: 1, first_seen: 1, last_seen: 1, severity: 1,
        confidence: 1, source: 1, summary: 1,
        evidence: 1, indicators: 1, techniques: 1,
        threat_actor: 1, threat_actors: 1, actors: 1
      })
      .sort({ report_id: 1, _id: 1 })
      .limit(MAX_GRAPH_DATABASE_ROWS + 1)
      .toArray();
    if (reports.length > MAX_GRAPH_DATABASE_ROWS) graph.markDatabaseRowsTruncated();
    const reportReferences = await addThreatReportRelationships(
      graph,
      reports.slice(0, MAX_GRAPH_DATABASE_ROWS),
      frontier
    );
    for (const name of reportReferences.actorNames) mongoActorNames.add(name);
    for (const attackId of reportReferences.attackIds) mongoAttackIds.add(attackId);
  }

  await enrichPostgresEntities(graph, [...mongoActorNames], [...mongoAttackIds]);
}

async function discoverRelationshipGraph(investigation) {
  const root = incidentNode(investigation.incident);
  const graph = createRelationshipGraph(root, DEFAULT_LIMITS);
  seedRelationshipGraph(graph, investigation);
  const expanded = new Set([root.id]);

  while (true) {
    const distances = graph.getDistances();
    const frontier = graph.getNodes().filter((node) => {
      const depth = distances.get(node.id);
      return depth !== undefined && depth < DEFAULT_LIMITS.max_depth && !expanded.has(node.id);
    });
    if (!frontier.length) break;
    const depth = Math.min(...frontier.map((node) => distances.get(node.id)));
    const current = frontier.filter((node) => distances.get(node.id) === depth);
    for (const node of current) expanded.add(node.id);
    await expandGraphFrontier(graph, current);
  }

  return graph.finalize();
}

async function getInvestigation(incidentId) {
  const incident = await query(`SELECT i.*, creator.name AS created_by_name, assignee.name AS assigned_to_name
    FROM incident i JOIN user_account creator ON creator.user_id = i.created_by
    LEFT JOIN user_account assignee ON assignee.user_id = i.assigned_to WHERE i.incident_id = $1`, [incidentId]);
  if (!incident.rowCount) throw apiError(404, 'Incident not found.');
  const [assets, vulnerabilityMatches, indicators, actors, techniques, responses, related] = await Promise.all([
    query(`SELECT a.*, ia.impact_type, ia.affected_at,
      COALESCE(json_agg(DISTINCT jsonb_build_object('software_id',s.software_id,'name',s.name,'vendor',s.vendor,'version',aws.installed_version,'catalog_version',s.version,'installed_at',aws.installed_at)) FILTER (WHERE s.software_id IS NOT NULL),'[]') AS software
      FROM incident_asset ia JOIN asset a ON a.asset_id=ia.asset_id LEFT JOIN asset_software aws ON aws.asset_id=a.asset_id LEFT JOIN software s ON s.software_id=aws.software_id WHERE ia.incident_id=$1 GROUP BY a.asset_id,ia.impact_type,ia.affected_at`, [incidentId]),
    query(`WITH incident_software AS (
      SELECT ia.incident_id,a.asset_id,a.hostname,aws.software_id,s.name AS software_name,s.vendor,
        aws.installed_version,s.version AS software_version
      FROM incident_asset ia
      JOIN asset a ON a.asset_id=ia.asset_id
      JOIN asset_software aws ON aws.asset_id=a.asset_id
      JOIN software s ON s.software_id=aws.software_id
      WHERE ia.incident_id=$1
    )
    SELECT ins.asset_id,ins.hostname,ins.software_id,ins.software_name,ins.vendor,
      ins.installed_version,ins.software_version,v.vuln_id,v.cve_id,v.cvss_score,v.status,
      vi.severity AS source_severity,vi.cvss_metrics,'SOFTWARE_VULN' AS match_source,
      NULL::bigint AS match_id,'SOFTWARE_VULN' AS match_type,FALSE AS analyst_verified,
      jsonb_build_object('reason','Version-specific software_vuln relationship; installed version must match the software record.')
        AS match_evidence
    FROM incident_software ins
    JOIN software_vuln sv ON sv.software_id=ins.software_id
    JOIN vulnerability v ON v.vuln_id=sv.vuln_id
    LEFT JOIN vulnerability_intelligence vi ON vi.vuln_id=v.vuln_id
    UNION ALL
    SELECT ins.asset_id,ins.hostname,ins.software_id,ins.software_name,ins.vendor,
      ins.installed_version,ins.software_version,v.vuln_id,v.cve_id,v.cvss_score,v.status,
      vi.severity AS source_severity,vi.cvss_metrics,'VULNERABILITY_SOFTWARE_MATCH' AS match_source,
      vm.match_id,vm.match_type,vm.analyst_verified,vm.evidence AS match_evidence
    FROM incident_software ins
    JOIN vulnerability_software_match vm ON vm.software_id=ins.software_id
      AND vm.match_type IN ('EXACT','PROBABLE')
    JOIN vulnerability_intelligence vi ON vi.intelligence_id=vm.intelligence_id
    JOIN vulnerability v ON v.vuln_id=vi.vuln_id
    ORDER BY asset_id,vuln_id,software_id,match_source`, [incidentId]),
    query('SELECT ind.*, ii.observed_at, ii.observation_context FROM incident_indicator ii JOIN indicator ind ON ind.indicator_id=ii.indicator_id WHERE ii.incident_id=$1', [incidentId]),
    query('SELECT DISTINCT ta.*, ai.indicator_id, ai.relationship_type, ai.confidence AS relationship_confidence FROM incident_indicator ii JOIN actor_indicator ai ON ai.indicator_id=ii.indicator_id JOIN threat_actor ta ON ta.actor_id=ai.actor_id WHERE ii.incident_id=$1', [incidentId]),
    query('SELECT t.*, it.confidence, it.source FROM incident_technique it JOIN technique t ON t.technique_id=it.technique_id WHERE it.incident_id=$1', [incidentId]),
    query('SELECT ra.*, u.name AS responder_name FROM response_action ra LEFT JOIN user_account u ON u.user_id=ra.responder_id WHERE ra.incident_id=$1 ORDER BY ra.performed_at DESC', [incidentId]),
    query(`SELECT DISTINCT i.incident_id,i.title,i.severity,i.status,i.detected_at,'SHARED_INDICATOR_OR_ASSET' AS relationship FROM incident i WHERE i.incident_id<>$1 AND
      (EXISTS (SELECT 1 FROM incident_indicator c JOIN incident_indicator o ON o.indicator_id=c.indicator_id WHERE c.incident_id=$1 AND o.incident_id=i.incident_id)
      OR EXISTS (SELECT 1 FROM incident_asset c JOIN incident_asset o ON o.asset_id=c.asset_id WHERE c.incident_id=$1 AND o.incident_id=i.incident_id)) ORDER BY i.detected_at DESC`, [incidentId])
  ]);
  const vulnerabilitiesByAsset = buildAssetVulnerabilities(vulnerabilityMatches.rows);
  const assetRows = assets.rows.map((asset) => ({
    ...asset,
    vulnerabilities: vulnerabilitiesByAsset.get(asset.asset_id) || []
  }));
  const values = indicators.rows.map((row) => row.value);
  const db = await getMongoDb();
  const intelligence = values.length ? await db.collection('threat_indicators').find({ indicator: { $in: values } }).project({ _id: 0 }).toArray() : [];
  return { incident: incident.rows[0], assets: assetRows, indicators: indicators.rows, threat_actors: actors.rows, techniques: techniques.rows, response_actions: responses.rows, related_incidents: related.rows, threat_intelligence: intelligence };
}

async function correlateIncident(incidentId) {
  const investigation = await getInvestigation(incidentId);
  const relationship_graph = await discoverRelationshipGraph(investigation);
  const findings = [];
  const repeated = await query(`SELECT ind.type,ind.value,COUNT(DISTINCT ii.incident_id) AS incident_count FROM incident_indicator ii JOIN indicator ind ON ind.indicator_id=ii.indicator_id WHERE ind.indicator_id IN (SELECT indicator_id FROM incident_indicator WHERE incident_id=$1) GROUP BY ind.indicator_id,ind.type,ind.value HAVING COUNT(DISTINCT ii.incident_id)>1`, [incidentId]);
  if (repeated.rowCount) findings.push({ rule: 'REPEATED_INDICATOR', message: 'Indicator appears in multiple incidents.', evidence: repeated.rows });
  const critical = investigation.assets.flatMap((asset) => asset.vulnerabilities
    .filter((vulnerability) => vulnerability.status === 'OPEN'
      && vulnerability.normalized_severity === 'CRITICAL'
      && vulnerability.version_match === 'MATCHED'
      && ['VERIFIED', 'PROBABLE'].includes(vulnerability.match_status))
    .map((vulnerability) => ({ hostname: asset.hostname, ...vulnerability })));
  if (critical.length) findings.push({
    rule: 'CRITICAL_VULNERABILITY',
    message: 'An open Critical-severity vulnerability has a version-supported match to an incident asset.',
    evidence: critical
  });
  if (investigation.threat_intelligence.length) findings.push({ rule: 'THREAT_INTELLIGENCE_MATCH', message: 'Indicator matches known threat intelligence.', evidence: investigation.threat_intelligence });
  const recurring = await query(`SELECT a.asset_id,a.hostname,COUNT(DISTINCT other.incident_id) AS incident_count FROM incident_asset current JOIN asset a ON a.asset_id=current.asset_id JOIN incident_asset other ON other.asset_id=a.asset_id WHERE current.incident_id=$1 GROUP BY a.asset_id,a.hostname HAVING COUNT(DISTINCT other.incident_id)>1`, [incidentId]);
  if (recurring.rowCount) findings.push({ rule: 'RECURRING_ASSET', message: 'Asset has appeared in multiple incidents.', evidence: recurring.rows });
  if (['OPEN', 'INVESTIGATING'].includes(investigation.incident.status) && !investigation.response_actions.length) findings.push({ rule: 'RESPONSE_GAP', message: 'Incident has no recorded response action.', evidence: [] });
  if (investigation.related_incidents.length) findings.push({ rule: 'RELATED_INCIDENT', message: 'Related incident detected.', evidence: investigation.related_incidents });
  return { incident_id: incidentId, findings, investigation, relationship_graph };
}

module.exports = { getInvestigation, correlateIncident, discoverRelationshipGraph };
