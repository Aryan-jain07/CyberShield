const DEFAULT_LIMITS = {
  max_depth: 4,
  max_nodes: 150,
  max_edges: 300,
  max_paths: 300
};

const SOURCE_RELIABILITY = {
  'postgres.incident_asset': 95,
  'postgres.asset_software': 95,
  'postgres.incident_indicator': 95,
  'postgres.incident_technique': 90,
  'postgres.actor_indicator': 85,
  'postgres.software_vuln': 75,
  'postgres.vulnerability_software_match': 80,
  'mongodb.threat_indicators': 70,
  'mongodb.threat_actors': 75,
  'mongodb.threat_reports': 75
};
const SCORE_WEIGHTS = {
  source_reliability: 0.30,
  evidence_quality: 0.30,
  analyst_verification: 0.25,
  relationship_confidence: 0.15
};
const PROBABLE_SCORE_THRESHOLD = 40;
const NON_QUALITY_EVIDENCE_FIELDS = new Set([
  'asset_id',
  'analyst_verified',
  'confidence',
  'installation_version_checked',
  'match_type',
  'match_status',
  'relationship_type',
  'relationship_confidence',
  'report_id',
  'report_title',
  'source',
  'source_record_id',
  'version_match'
]);
const RELATIONSHIP_DESCRIPTIONS = {
  INCIDENT_AFFECTS_ASSET: 'affects',
  ASSET_HAS_SOFTWARE: 'has installed software',
  SOFTWARE_HAS_VULNERABILITY: 'is associated with vulnerability',
  INCIDENT_OBSERVED_INDICATOR: 'observed indicator',
  INCIDENT_MAPPED_TO_TECHNIQUE: 'is mapped to technique',
  INDICATOR_ATTRIBUTED_TO_ACTOR: 'is attributed to threat actor',
  INDICATOR_ASSOCIATED_WITH_TECHNIQUE: 'is associated with technique',
  ACTOR_ASSOCIATED_WITH_INDICATOR: 'is associated with indicator',
  REPORT_CITES_INDICATOR: 'cites indicator',
  REPORT_ASSOCIATED_WITH_ACTOR: 'identifies threat actor',
  REPORT_ASSOCIATED_WITH_TECHNIQUE: 'identifies technique'
};

function roundScore(value) {
  return Math.round(value * 100) / 100;
}

function hasValue(value, seen = new Set()) {
  if (value === undefined || value === null) return false;
  if (typeof value === 'string') return value.trim().length > 0;
  if (typeof value === 'number') return Number.isFinite(value);
  if (typeof value === 'boolean') return true;
  if (value instanceof Date) return Number.isFinite(value.getTime());
  if (typeof value !== 'object' || seen.has(value)) return false;
  seen.add(value);
  const children = Array.isArray(value) ? value : Object.values(value);
  const result = children.some((child) => hasValue(child, seen));
  seen.delete(value);
  return result;
}

function evidenceQuality(evidence) {
  const supportingFields = Object.entries(evidence || {}).filter(([key, value]) => (
    !NON_QUALITY_EVIDENCE_FIELDS.has(key) && hasValue(value)
  ));
  return Math.min(100, supportingFields.length * 25);
}

function normalizeRelationshipConfidence(evidence) {
  const rawValue = evidence.relationship_confidence ?? evidence.confidence;
  if ((typeof rawValue !== 'number' && typeof rawValue !== 'string')
    || (typeof rawValue === 'string' && !rawValue.trim())) return 0;
  const value = Number(rawValue);
  if (!Number.isFinite(value) || value < 0) return 0;
  return Math.min(100, value <= 1 ? value * 100 : value);
}

function scoreEdge(edge) {
  const evidence = edge.evidence || {};
  const factors = {
    source_reliability: SOURCE_RELIABILITY[edge.source_system] || 50,
    evidence_quality: evidenceQuality(evidence),
    analyst_verification: evidence.analyst_verified === true ? 100 : 0,
    relationship_confidence: normalizeRelationshipConfidence(evidence)
  };
  const score = Object.entries(SCORE_WEIGHTS).reduce(
    (total, [factor, weight]) => total + factors[factor] * weight,
    0
  );
  return { score: roundScore(score), factors };
}

function classifyEdge(edge, confidenceScore, factors, provenance) {
  const evidence = edge.evidence || {};
  const matchStatus = String(evidence.match_status || '').toUpperCase();
  const versionMatch = String(evidence.version_match || '').toUpperCase();
  const hasSupportingEvidence = factors.evidence_quality > 0
    || factors.relationship_confidence > 0;
  const hasProvenance = Boolean(provenance.source_system && provenance.source_record_id);
  if (!hasProvenance || !hasSupportingEvidence
    || matchStatus === 'UNVERIFIED'
    || versionMatch === 'UNVERIFIED'
    || versionMatch === 'NOT_MATCHED'
    || evidence.installation_version_checked === false) {
    return 'UNVERIFIED';
  }
  if (edge.relationship === 'SOFTWARE_HAS_VULNERABILITY' && versionMatch !== 'MATCHED') {
    return 'UNVERIFIED';
  }
  if (evidence.analyst_verified === true) return 'VERIFIED';
  return confidenceScore >= PROBABLE_SCORE_THRESHOLD ? 'PROBABLE' : 'UNVERIFIED';
}

function collectTimestamps(value, output = {}, parentKey = '', depth = 0) {
  if (!value || depth > 5 || typeof value !== 'object') return output;
  for (const key of Object.keys(value).sort()) {
    const item = value[key];
    const path = parentKey ? `${parentKey}.${key}` : key;
    if (/(?:_at|_seen|_date|timestamp)$/i.test(key) && hasValue(item)) {
      output[path] = item instanceof Date ? item.toISOString() : item;
    }
    if (item && typeof item === 'object' && !(item instanceof Date)) {
      collectTimestamps(item, output, path, depth + 1);
    }
  }
  return output;
}

function makeProvenance(edge) {
  const sourceSystem = edge.source_system || null;
  const sourceRecordId = Object.prototype.hasOwnProperty.call(edge, 'source_record_id')
    ? edge.source_record_id
    : edge.provenance && edge.provenance.source_record_id;
  const [system, ...nameParts] = String(sourceSystem || '').split('.');
  const sourceName = nameParts.join('.') || null;
  return {
    source_system: sourceSystem,
    source_type: system === 'postgres' ? 'table' : system === 'mongodb' ? 'collection' : null,
    source_name: sourceName,
    source_record_id: sourceRecordId == null ? null : String(sourceRecordId),
    timestamps: collectTimestamps(edge.evidence || {})
  };
}

function formatEvidenceValue(value) {
  let formatted;
  if (typeof value === 'string') formatted = value;
  else if (typeof value === 'object') formatted = JSON.stringify(value);
  else formatted = String(value);
  return formatted.length > 100 ? `${formatted.slice(0, 97)}...` : formatted;
}

function edgeExplanation(edge, sourceNode, targetNode, classification, confidenceScore, provenance) {
  const description = RELATIONSHIP_DESCRIPTIONS[edge.relationship]
    || `is connected by ${String(edge.relationship || 'a recorded relationship').toLowerCase().replace(/_/g, ' ')}`;
  const details = Object.entries(edge.evidence || {})
    .filter(([, value]) => hasValue(value))
    .sort(([left], [right]) => left.localeCompare(right))
    .slice(0, 4)
    .map(([key, value]) => `${key.replace(/_/g, ' ')}: ${formatEvidenceValue(value)}`);
  const record = provenance.source_record_id
    ? `${provenance.source_system} record ${provenance.source_record_id}`
    : `source ${provenance.source_system || 'not recorded'}`;
  const evidenceText = details.length
    ? `Supporting evidence: ${details.join('; ')}.`
    : 'No supporting evidence attributes were recorded.';
  return `${sourceNode.label} ${description} ${targetNode.label}, based on ${record}. ${evidenceText} Classified ${classification} with confidence ${confidenceScore}/100.`;
}

function createRelationshipGraph(rootNode, limits = {}) {
  const resolvedLimits = {
    max_depth: Math.min(limits.max_depth || DEFAULT_LIMITS.max_depth, DEFAULT_LIMITS.max_depth),
    max_nodes: Math.min(limits.max_nodes || DEFAULT_LIMITS.max_nodes, DEFAULT_LIMITS.max_nodes),
    max_edges: Math.min(limits.max_edges || DEFAULT_LIMITS.max_edges, DEFAULT_LIMITS.max_edges),
    max_paths: Math.min(limits.max_paths || DEFAULT_LIMITS.max_paths, DEFAULT_LIMITS.max_paths)
  };
  const nodes = new Map();
  const edges = new Map();
  const truncated = { nodes: false, edges: false, paths: false, database_rows: false };

  function addNode(node) {
    const existing = nodes.get(node.id);
    if (existing) {
      existing.properties = { ...existing.properties, ...node.properties };
      existing.sources = [...new Set([...existing.sources, ...(node.sources || [])])].sort();
      if (!existing.label && node.label) existing.label = node.label;
      return true;
    }
    if (nodes.size >= resolvedLimits.max_nodes) {
      truncated.nodes = true;
      return false;
    }
    nodes.set(node.id, {
      id: node.id,
      type: node.type,
      label: node.label,
      entity_id: node.entity_id,
      properties: node.properties || {},
      sources: [...new Set(node.sources || [])].sort()
    });
    return true;
  }

  function addEdge(edge) {
    if (!nodes.has(edge.source) || !nodes.has(edge.target)) return false;
    const edgeId = edge.id || [
      edge.source,
      edge.relationship,
      edge.target,
      edge.source_system,
      JSON.stringify(edge.evidence || {})
    ].join('|');
    if (edges.has(edgeId)) return true;
    if (edges.size >= resolvedLimits.max_edges) {
      truncated.edges = true;
      return false;
    }
    const provenance = makeProvenance({ ...edge, id: edgeId });
    const { score, factors } = scoreEdge(edge);
    const classification = classifyEdge(edge, score, factors, provenance);
    const sourceNode = nodes.get(edge.source);
    const targetNode = nodes.get(edge.target);
    edges.set(edgeId, {
      id: edgeId,
      source: edge.source,
      target: edge.target,
      relationship: edge.relationship,
      source_system: edge.source_system,
      source_record_id: provenance.source_record_id,
      provenance,
      evidence: edge.evidence || {},
      confidence_score: score,
      confidence_factors: factors,
      classification,
      explanation: edge.explanation || edgeExplanation(
        edge, sourceNode, targetNode, classification, score, provenance
      )
    });
    return true;
  }

  function addRelationship(sourceNode, targetNode, edge) {
    const edgeId = edge.id || [
      sourceNode.id,
      edge.relationship,
      targetNode.id,
      edge.source_system,
      JSON.stringify(edge.evidence || {})
    ].join('|');
    if (edges.has(edgeId)) return true;
    if (edges.size >= resolvedLimits.max_edges) {
      truncated.edges = true;
      return false;
    }
    const missingNodes = new Set([sourceNode.id, targetNode.id].filter((id) => !nodes.has(id)));
    if (nodes.size + missingNodes.size > resolvedLimits.max_nodes) {
      truncated.nodes = true;
      return false;
    }
    addNode(sourceNode);
    addNode(targetNode);
    return addEdge({ ...edge, id: edgeId, source: sourceNode.id, target: targetNode.id });
  }

  function hasRelationship(sourceId, targetId, relationship, sourceSystem, sourceRecordId) {
    if (sourceRecordId === undefined || sourceRecordId === null) return false;
    return [...edges.values()].some((edge) => (
      edge.source === sourceId
      && edge.target === targetId
      && edge.relationship === relationship
      && edge.source_system === sourceSystem
      && edge.source_record_id === String(sourceRecordId)
    ));
  }

  function edgeForPath(edge, nodeIds) {
    if (edge.relationship !== 'SOFTWARE_HAS_VULNERABILITY'
      || edge.evidence.asset_id === undefined || edge.evidence.asset_id === null) return edge;
    const sourceNode = nodes.get(edge.source);
    const targetNode = nodes.get(edge.target);
    const softwareId = sourceNode && sourceNode.type === 'software'
      ? edge.source
      : targetNode && targetNode.type === 'software'
        ? edge.target
        : null;
    if (!softwareId) return edge;
    const softwareIndex = nodeIds.indexOf(softwareId);
    const assetId = nodeIds.slice(0, softwareIndex)
      .filter((nodeId) => nodes.get(nodeId)?.type === 'asset')
      .pop();
    const expectedAssetId = `asset:${edge.evidence.asset_id}`;
    if (assetId === expectedAssetId) return edge;
    return {
      ...edge,
      confidence_score: 0,
      classification: 'UNVERIFIED',
      explanation: `${edge.explanation} This path reaches the software through ${assetId || 'no asset node'}, but the installation evidence belongs to ${expectedAssetId}; applicability is unverified.`
    };
  }

  function getDistances() {
    const distances = new Map([[rootNode.id, 0]]);
    const queue = [rootNode.id];
    for (let cursor = 0; cursor < queue.length; cursor += 1) {
      const currentId = queue[cursor];
      const depth = distances.get(currentId);
      if (depth >= resolvedLimits.max_depth) continue;
      for (const edge of edges.values()) {
        const nextId = edge.source === currentId
          ? edge.target
          : edge.target === currentId
            ? edge.source
            : null;
        if (nextId && !distances.has(nextId)) {
          distances.set(nextId, depth + 1);
          queue.push(nextId);
        }
      }
    }
    return distances;
  }

  function buildPaths() {
    const adjacency = new Map();
    for (const edge of edges.values()) {
      if (!adjacency.has(edge.source)) adjacency.set(edge.source, []);
      if (!adjacency.has(edge.target)) adjacency.set(edge.target, []);
      adjacency.get(edge.source).push({ edge, next: edge.target });
      adjacency.get(edge.target).push({ edge, next: edge.source });
    }
    for (const entries of adjacency.values()) {
      entries.sort((left, right) => (
        left.next.localeCompare(right.next)
        || left.edge.relationship.localeCompare(right.edge.relationship)
        || left.edge.id.localeCompare(right.edge.id)
      ));
    }

    const paths = [];
    const queue = [{ node_ids: [rootNode.id], edge_ids: [] }];
    const seenPaths = new Set();
    for (let cursor = 0; cursor < queue.length; cursor += 1) {
      const path = queue[cursor];
      const hops = path.edge_ids.length;
      if (hops > 0) {
        const key = `${path.node_ids.join('>')}|${path.edge_ids.join('>')}`;
        if (!seenPaths.has(key)) {
          if (paths.length >= resolvedLimits.max_paths) {
            truncated.paths = true;
            break;
          }
          seenPaths.add(key);
          const pathEdges = path.edge_ids.map((edgeId) => edges.get(edgeId))
            .map((edge) => edgeForPath(edge, path.node_ids));
          const confidenceScore = Math.min(...pathEdges.map((edge) => edge.confidence_score));
          const classification = pathEdges.every((edge) => edge.classification === 'VERIFIED')
            ? 'VERIFIED'
            : pathEdges.every((edge) => ['VERIFIED', 'PROBABLE'].includes(edge.classification))
              && confidenceScore >= PROBABLE_SCORE_THRESHOLD
              ? 'PROBABLE'
              : 'UNVERIFIED';
          paths.push({
            ...path,
            hop_count: hops,
            confidence_score: confidenceScore,
            classification,
            edge_confidence_scores: pathEdges.map((edge) => ({
              edge_id: edge.id,
              confidence_score: edge.confidence_score,
              classification: edge.classification
            })),
            explanation: `Path of ${hops} hop(s): ${pathEdges.map((edge) => edge.explanation).join(' Then, ')} Combined confidence is the lowest edge score (${confidenceScore}/100); classified ${classification}.`,
            steps: path.edge_ids.map((edgeId, index) => ({
              edge_id: edgeId,
              from: path.node_ids[index],
              to: path.node_ids[index + 1]
            }))
          });
        }
      }
      if (hops >= resolvedLimits.max_depth) continue;
      for (const { edge, next } of adjacency.get(path.node_ids[path.node_ids.length - 1]) || []) {
        if (path.node_ids.includes(next)) continue;
        if (paths.length + queue.length - cursor - 1 >= resolvedLimits.max_paths) {
          truncated.paths = true;
          break;
        }
        queue.push({
          node_ids: [...path.node_ids, next],
          edge_ids: [...path.edge_ids, edge.id]
        });
      }
    }
    return paths;
  }

  addNode(rootNode);

  return {
    addNode,
    addEdge,
    addRelationship,
    hasRelationship,
    getNodes() { return [...nodes.values()]; },
    getDistances,
    markDatabaseRowsTruncated() { truncated.database_rows = true; },
    finalize() {
      const paths = buildPaths();
      return {
        root_id: rootNode.id,
        limits: resolvedLimits,
        truncated: { ...truncated },
        nodes: [...nodes.values()].sort((left, right) => left.id.localeCompare(right.id)),
        edges: [...edges.values()].sort((left, right) => left.id.localeCompare(right.id)),
        paths
      };
    }
  };
}

module.exports = { createRelationshipGraph, DEFAULT_LIMITS };
