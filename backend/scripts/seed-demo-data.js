/* eslint-disable no-console */
'use strict';

const crypto = require('node:crypto');
const bcrypt = require('bcrypt');
const { MongoClient } = require('mongodb');
const { Pool } = require('pg');

const DEMO_SOURCE = 'CyberShield Synthetic Demo';
const TARGETS = Object.freeze({
  users: 18,
  assets: 120,
  software: 120,
  vulnerabilities: 250,
  incidents: 90,
  indicators: 175,
  threat_actors: 18,
  techniques: 40,
  response_actions: 175,
  audit_logs: 400,
  mongo_indicators: 175
});

const ROLE_NAMES = [
  'Security Analyst',
  'Incident Responder',
  'Threat Researcher',
  'Viewer',
  'Admin'
];

const TECHNIQUES = [
  {
    attack_id: 'T1059',
    name: 'Command and Scripting Interpreter',
    tactic: 'Execution',
    description: 'Adversaries abuse command and scripting interpreters to execute commands.'
  },
  {
    attack_id: 'T1059.003',
    name: 'Windows Command Shell',
    tactic: 'Execution',
    description: 'Adversaries use the Windows command shell to execute commands and scripts.'
  },
  {
    attack_id: 'T1055',
    name: 'Process Injection',
    tactic: 'Defense Evasion',
    description: 'Adversaries inject code into processes to evade defenses or elevate privileges.'
  },
  {
    attack_id: 'T1070',
    name: 'Indicator Removal',
    tactic: 'Defense Evasion',
    description: 'Adversaries remove or alter artifacts to eliminate evidence of their activity.'
  },
  {
    attack_id: 'T1070.004',
    name: 'File Deletion',
    tactic: 'Defense Evasion',
    description: 'Adversaries delete files to remove evidence or disrupt recovery.'
  },
  {
    attack_id: 'T1087',
    name: 'Account Discovery',
    tactic: 'Discovery',
    description: 'Adversaries enumerate local or domain accounts.'
  },
  {
    attack_id: 'T1018',
    name: 'Remote System Discovery',
    tactic: 'Discovery',
    description: 'Adversaries identify remote systems on a network.'
  },
  {
    attack_id: 'T1041',
    name: 'Exfiltration Over C2 Channel',
    tactic: 'Exfiltration',
    description: 'Adversaries exfiltrate data over an existing command-and-control channel.'
  },
  {
    attack_id: 'T1048',
    name: 'Exfiltration Over Alternative Protocol',
    tactic: 'Exfiltration',
    description: 'Adversaries exfiltrate data using a protocol other than the command-and-control channel.'
  },
  {
    attack_id: 'T1055.012',
    name: 'Process Hollowing',
    tactic: 'Defense Evasion',
    description: 'Adversaries hollow a legitimate process and replace its executable content.'
  },
  {
    attack_id: 'T1090',
    name: 'Proxy',
    tactic: 'Command and Control',
    description: 'Adversaries route command-and-control traffic through an intermediary system.'
  },
  {
    attack_id: 'T1090.002',
    name: 'External Proxy',
    tactic: 'Command and Control',
    description: 'Adversaries use an external proxy to relay command-and-control traffic.'
  },
  {
    attack_id: 'T1090.003',
    name: 'Multi-hop Proxy',
    tactic: 'Command and Control',
    description: 'Adversaries use multiple proxies to obscure network traffic.'
  },
  {
    attack_id: 'T1102',
    name: 'Web Service',
    tactic: 'Command and Control',
    description: 'Adversaries use web services to communicate with compromised systems.'
  },
  {
    attack_id: 'T1133',
    name: 'External Remote Services',
    tactic: 'Persistence',
    description: 'Adversaries use external remote services to maintain access.'
  },
  {
    attack_id: 'T1199',
    name: 'Trusted Relationship',
    tactic: 'Initial Access',
    description: 'Adversaries abuse trusted relationships to gain access to a target.'
  },
  {
    attack_id: 'T1543',
    name: 'Create or Modify System Process',
    tactic: 'Persistence',
    description: 'Adversaries create or modify system processes to establish persistence.'
  },
  {
    attack_id: 'T1543.003',
    name: 'Windows Service',
    tactic: 'Persistence',
    description: 'Adversaries create or modify Windows services to execute malicious code.'
  },
  {
    attack_id: 'T1560',
    name: 'Archive Collected Data',
    tactic: 'Collection',
    description: 'Adversaries compress and archive collected data before exfiltration.'
  },
  {
    attack_id: 'T1567',
    name: 'Exfiltration Over Web Service',
    tactic: 'Exfiltration',
    description: 'Adversaries exfiltrate data through web services.'
  }
];

const SCENARIOS = [
  {
    code: 'RANSOMWARE',
    category: 'Ransomware',
    severity: 'CRITICAL',
    title: 'Ransomware encrypts a shared-services cluster',
    description: 'Synthetic demonstration: endpoint telemetry detected file encryption and a ransom note across multiple managed assets. Investigators isolated affected systems and preserved recovery evidence.',
    impact_type: 'ENCRYPTED_FILES',
    attack_ids: ['T1486', 'T1021'],
    response_types: ['HOST_ISOLATION', 'BACKUP_VALIDATION', 'CREDENTIAL_ROTATION']
  },
  {
    code: 'PHISHING',
    category: 'Phishing',
    severity: 'HIGH',
    title: 'Phishing campaign leads to credential compromise',
    description: 'Synthetic demonstration: an employee followed a credential-harvesting link, entered account credentials, and generated an anomalous sign-in. The account was disabled while access logs were reviewed.',
    impact_type: 'CREDENTIAL_EXPOSURE',
    attack_ids: ['T1566', 'T1204'],
    response_types: ['ACCOUNT_DISABLED', 'URL_BLOCKED', 'SESSION_REVOKED']
  },
  {
    code: 'ACCOUNT_ACCESS',
    category: 'Unauthorized Access',
    severity: 'HIGH',
    title: 'Unauthorized access and suspicious account activity',
    description: 'Synthetic demonstration: authentication logs show an unapproved remote session followed by unusual account changes. The account owner denied initiating the activity.',
    impact_type: 'UNAUTHORIZED_SESSION',
    attack_ids: ['T1078', 'T1110'],
    response_types: ['ACCOUNT_DISABLED', 'MFA_RESET', 'AUTH_LOG_REVIEW']
  },
  {
    code: 'MALWARE',
    category: 'Malware',
    severity: 'HIGH',
    title: 'Malware infection with endpoint beaconing',
    description: 'Synthetic demonstration: endpoint detection quarantined a malicious executable and recorded periodic outbound connections. Responders isolated the endpoint and collected forensic evidence.',
    impact_type: 'MALWARE_EXECUTION',
    attack_ids: ['T1059.001', 'T1071.001'],
    response_types: ['HOST_ISOLATION', 'MALWARE_QUARANTINE', 'IOC_BLOCKED']
  },
  {
    code: 'DATA_EXPOSURE',
    category: 'Data Breach',
    severity: 'CRITICAL',
    title: 'Data exposure with suspicious outbound transfer',
    description: 'Synthetic demonstration: database audit records and network telemetry indicate that a transfer of protected test records exceeded the approved baseline. Investigators restricted access and preserved transfer logs.',
    impact_type: 'SUSPICIOUS_DATA_TRANSFER',
    attack_ids: ['T1041', 'T1567'],
    response_types: ['TRANSFER_BLOCKED', 'ACCESS_REVOKED', 'DATA_SCOPE_REVIEW']
  }
];

const SEED_EPOCH = Date.parse('2026-12-01T00:00:00.000Z');

function pad(value, width = 3) {
  return String(value).padStart(width, '0');
}

function makeIndicator(index) {
  const type = ['IP', 'DOMAIN', 'URL', 'HASH', 'EMAIL'][(index - 1) % 5];
  const values = {
    IP: `198.51.100.${1 + ((index - 1) % 250)}`,
    DOMAIN: `demo-threat-${pad(index)}.example.test`,
    URL: `https://demo-threat-${pad(index)}.example.test/payload`,
    HASH: crypto.createHash('sha256').update(`cybershield-demo-indicator-${index}`).digest('hex'),
    EMAIL: `contact-${pad(index)}@example.test`
  };
  return { type, value: values[type] };
}

function getSeedPlan(counts) {
  return Object.fromEntries(Object.entries(TARGETS).map(([name, target]) => [
    name,
    { current: Number(counts[name] || 0), target, add: Math.max(0, target - Number(counts[name] || 0)) }
  ]));
}

function parseSeedArguments(args = []) {
  if (args.some((argument) => !['--apply', '--dry-run'].includes(argument))
    || args.includes('--apply') && args.includes('--dry-run')) {
    throw new Error('Use either --dry-run or --apply; the default is --dry-run.');
  }
  return { apply: args.includes('--apply') };
}

function assertLocalDemoTarget(postgres, mongoUri) {
  let postgresHost;
  let mongoHost;
  try {
    postgresHost = postgres.connectionString
      ? new URL(postgres.connectionString).hostname
      : postgres.host;
    mongoHost = new URL(mongoUri).hostname;
  } catch {
    throw new Error('Demo seeding requires valid local PostgreSQL and MongoDB connection settings.');
  }

  const isLoopback = (host) => ['localhost', '127.0.0.1', '[::1]', '::1']
    .includes(String(host || '').toLowerCase());
  if (!isLoopback(postgresHost) || !isLoopback(mongoHost)) {
    throw new Error('Demo seeding with --apply is restricted to localhost or loopback databases.');
  }
}

function requireDemoUserPassword(password) {
  if (typeof password !== 'string' || password.length < 16) {
    throw new Error(
      'Set a unique DEMO_USER_PASSWORD of at least 16 characters for this disposable local demo.'
    );
  }
  return password;
}

async function scalar(client, sql, values = []) {
  const result = await client.query(sql, values);
  return Number(result.rows[0].count);
}

async function ensureRows(client, {
  totalSql,
  demoSql,
  demoValues = [],
  target,
  minimumDemo,
  maximumCandidates,
  insertCandidate
}) {
  let total = await scalar(client, totalSql);
  let demo = await scalar(client, demoSql, demoValues);
  for (let index = 1; index <= maximumCandidates && (total < target || demo < minimumDemo); index += 1) {
    const result = await insertCandidate(index);
    if (result.rowCount) {
      total += 1;
      demo += 1;
    }
  }
  if (total < target || demo < minimumDemo) {
    throw new Error('Unable to reach a configured synthetic demo-data target without overwriting existing rows.');
  }
  return { total, demo };
}

async function readPostgresCounts(client) {
  const result = await client.query(`
    SELECT
      (SELECT COUNT(*) FROM user_account) AS users,
      (SELECT COUNT(*) FROM asset) AS assets,
      (SELECT COUNT(*) FROM software) AS software,
      (SELECT COUNT(*) FROM vulnerability) AS vulnerabilities,
      (SELECT COUNT(*) FROM incident) AS incidents,
      (SELECT COUNT(*) FROM indicator) AS indicators,
      (SELECT COUNT(*) FROM threat_actor) AS threat_actors,
      (SELECT COUNT(*) FROM technique) AS techniques,
      (SELECT COUNT(*) FROM response_action) AS response_actions,
      (SELECT COUNT(*) FROM audit_log) AS audit_logs
  `);
  return Object.fromEntries(Object.entries(result.rows[0]).map(([key, value]) => [key, Number(value)]));
}

async function ensureRoles(client) {
  const roles = [
    ['Admin', 'Manages the platform and security configuration.'],
    ['Security Analyst', 'Investigates alerts and creates incidents.'],
    ['Incident Responder', 'Executes containment and remediation actions.'],
    ['Threat Researcher', 'Maintains threat intelligence and adversary context.'],
    ['Viewer', 'Has read-only access to investigation data.']
  ];
  for (const [name, description] of roles) {
    await client.query(
      'INSERT INTO role (role_name, description) VALUES ($1, $2) ON CONFLICT (role_name) DO NOTHING',
      [name, description]
    );
  }
}

async function ensureUsers(client, demoUserPassword) {
  const roles = await client.query('SELECT role_id, role_name FROM role');
  const roleIds = new Map(roles.rows.map((row) => [row.role_name, row.role_id]));
  const passwordHash = await bcrypt.hash(demoUserPassword, 12);
  const records = [
    ['demo.user001@cybershield.test', 'Demo Analyst 01', 'Security Analyst'],
    ['demo.user002@cybershield.test', 'Demo Responder 02', 'Incident Responder'],
    ['demo.user003@cybershield.test', 'Demo Researcher 03', 'Threat Researcher'],
    ['demo.user004@cybershield.test', 'Demo Viewer 04', 'Viewer'],
    ['demo.user005@cybershield.test', 'Demo Administrator 05', 'Admin']
  ];
  for (let index = 6; index <= 30; index += 1) {
    records.push([
      `demo.user${pad(index)}@cybershield.test`,
      `Demo Analyst ${pad(index)}`,
      ROLE_NAMES[(index - 1) % ROLE_NAMES.length]
    ]);
  }
  await ensureRows(client, {
    totalSql: 'SELECT COUNT(*) AS count FROM user_account',
    demoSql: "SELECT COUNT(*) AS count FROM user_account WHERE email LIKE 'demo.user%@cybershield.test'",
    target: TARGETS.users,
    minimumDemo: 5,
    maximumCandidates: records.length,
    insertCandidate: (index) => {
      const [email, name, roleName] = records[index - 1];
      return client.query(
        `INSERT INTO user_account (name, email, password_hash, role_id)
         VALUES ($1, $2, $3, $4) ON CONFLICT (email) DO NOTHING`,
        [name, email, passwordHash, roleIds.get(roleName)]
      );
    }
  });
}

async function ensureAssets(client) {
  const users = await client.query(
    "SELECT user_id FROM user_account WHERE email LIKE 'demo.user%@cybershield.test' ORDER BY email"
  );
  const userIds = users.rows.map((row) => row.user_id);
  await ensureRows(client, {
    totalSql: 'SELECT COUNT(*) AS count FROM asset',
    demoSql: "SELECT COUNT(*) AS count FROM asset WHERE hostname LIKE 'CS-DEMO-HOST-%'",
    target: TARGETS.assets,
    minimumDemo: 35,
    maximumCandidates: 250,
    insertCandidate: (index) => client.query(
      `INSERT INTO asset (hostname, asset_type, ip_address, criticality, status, owner_user_id)
       VALUES ($1, $2, $3::inet, $4, $5, $6) ON CONFLICT DO NOTHING`,
      [
        `CS-DEMO-HOST-${pad(index)}`,
        ['WORKSTATION', 'SERVER', 'DATABASE', 'NETWORK_DEVICE'][(index - 1) % 4],
        `10.250.${Math.floor((index - 1) / 250)}.${1 + ((index - 1) % 250)}`,
        ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'][(index - 1) % 4],
        index % 17 === 0 ? 'QUARANTINED' : 'ACTIVE',
        userIds[(index - 1) % userIds.length]
      ]
    )
  });
}

async function ensureSoftware(client) {
  await ensureRows(client, {
    totalSql: 'SELECT COUNT(*) AS count FROM software',
    demoSql: "SELECT COUNT(*) AS count FROM software WHERE vendor = 'CyberShield Demo'",
    target: TARGETS.software,
    minimumDemo: 35,
    maximumCandidates: 250,
    insertCandidate: (index) => client.query(
      `INSERT INTO software (name, vendor, version) VALUES ($1, 'CyberShield Demo', $2)
       ON CONFLICT (name, vendor, version) DO NOTHING`,
      [`Demo Endpoint Component ${pad(index)}`, `1.${Math.floor((index - 1) / 20)}.${(index - 1) % 20}`]
    )
  });
}

function vulnerabilityFor(index) {
  const scores = [9.8, 9.1, 8.2, 7.5, 6.4, 5.3, 4.1, 3.2, 2.4];
  const statuses = ['OPEN', 'OPEN', 'OPEN', 'PATCHED', 'MITIGATED', 'ACCEPTED_RISK'];
  return {
    cveId: `CVE-2099-${String(9000000 + index).padStart(7, '0')}`,
    score: scores[(index - 1) % scores.length],
    status: statuses[(index - 1) % statuses.length]
  };
}

async function ensureVulnerabilities(client) {
  await ensureRows(client, {
    totalSql: 'SELECT COUNT(*) AS count FROM vulnerability',
    demoSql: "SELECT COUNT(*) AS count FROM vulnerability WHERE cve_id LIKE 'CVE-2099-9000%'",
    target: TARGETS.vulnerabilities,
    minimumDemo: 80,
    maximumCandidates: 500,
    insertCandidate: (index) => {
      const item = vulnerabilityFor(index);
      return client.query(
        `INSERT INTO vulnerability (cve_id, description, cvss_score, status)
         VALUES ($1, $2, $3, $4) ON CONFLICT (cve_id) DO NOTHING`,
        [
          item.cveId,
          `[SYNTHETIC DEMO ONLY] Demonstration vulnerability ${pad(index)}. This is not a real CVE record.`,
          item.score,
          item.status
        ]
      );
    }
  });
}

async function ensureIndicators(client) {
  const candidateValues = Array.from({ length: 250 }, (_value, index) => makeIndicator(index + 1).value);
  await ensureRows(client, {
    totalSql: 'SELECT COUNT(*) AS count FROM indicator',
    demoSql: 'SELECT COUNT(*) AS count FROM indicator WHERE value = ANY($1::text[])',
    demoValues: [candidateValues],
    target: TARGETS.indicators,
    minimumDemo: 75,
    maximumCandidates: candidateValues.length,
    insertCandidate: (index) => {
      const item = makeIndicator(index);
      const firstSeen = new Date(SEED_EPOCH - ((index % 200) + 14) * 86_400_000);
      const lastSeen = new Date(SEED_EPOCH - (index % 14) * 86_400_000);
      return client.query(
        `INSERT INTO indicator (type, value, confidence, first_seen, last_seen)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (type, value) DO NOTHING`,
        [item.type, item.value, 55 + (index % 45), firstSeen, lastSeen]
      );
    }
  });
}

async function ensureActors(client) {
  await ensureRows(client, {
    totalSql: 'SELECT COUNT(*) AS count FROM threat_actor',
    demoSql: "SELECT COUNT(*) AS count FROM threat_actor WHERE description LIKE 'CyberShield synthetic demo:%'",
    target: TARGETS.threat_actors,
    minimumDemo: 5,
    maximumCandidates: 100,
    insertCandidate: (index) => client.query(
      `INSERT INTO threat_actor (name, description, confidence)
       VALUES ($1, $2, $3) ON CONFLICT (name) DO NOTHING`,
      [
        `CyberShield Demo Actor ${pad(index)}`,
        `CyberShield synthetic demo: fictional actor profile ${pad(index)}; not a real-world attribution.`,
        60 + (index % 40)
      ]
    )
  });
}

async function ensureTechniques(client) {
  const ids = TECHNIQUES.map((item) => item.attack_id);
  await ensureRows(client, {
    totalSql: 'SELECT COUNT(*) AS count FROM technique',
    demoSql: 'SELECT COUNT(*) AS count FROM technique WHERE attack_id = ANY($1::text[])',
    demoValues: [ids],
    target: TARGETS.techniques,
    minimumDemo: TECHNIQUES.length,
    maximumCandidates: TECHNIQUES.length,
    insertCandidate: (index) => {
      const technique = TECHNIQUES[index - 1];
      return client.query(
        `INSERT INTO technique (attack_id, name, tactic, description)
         VALUES ($1, $2, $3, $4) ON CONFLICT (attack_id) DO NOTHING`,
        [technique.attack_id, technique.name, technique.tactic, technique.description]
      );
    }
  });
}

async function linkSoftwareAndVulnerabilities(client) {
  const [assets, software, vulnerabilities] = await Promise.all([
    client.query("SELECT asset_id FROM asset WHERE hostname LIKE 'CS-DEMO-HOST-%' ORDER BY hostname"),
    client.query("SELECT software_id, name, vendor, version FROM software WHERE vendor = 'CyberShield Demo' ORDER BY name"),
    client.query("SELECT vuln_id, cve_id, cvss_score FROM vulnerability WHERE cve_id LIKE 'CVE-2099-9000%' ORDER BY cve_id")
  ]);
  if (!assets.rowCount || !software.rowCount || !vulnerabilities.rowCount) {
    throw new Error('Synthetic assets, software, or vulnerabilities are missing after target preparation.');
  }

  for (let index = 0; index < assets.rows.length; index += 1) {
    for (let offset = 0; offset < 3; offset += 1) {
      const item = software.rows[(index + offset) % software.rowCount];
      await client.query(
        `INSERT INTO asset_software (asset_id, software_id, installed_version, installed_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT (asset_id, software_id) DO NOTHING`,
        [assets.rows[index].asset_id, item.software_id, item.version, new Date(SEED_EPOCH - (index + 10) * 86_400_000)]
      );
    }
  }

  for (let index = 0; index < vulnerabilities.rows.length; index += 1) {
    const vuln = vulnerabilities.rows[index];
    const product = software.rows[index % software.rowCount];
    await client.query(
      `INSERT INTO software_vuln (software_id, vuln_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [product.software_id, vuln.vuln_id]
    );
    const severity = Number(vuln.cvss_score) >= 9 ? 'CRITICAL'
      : Number(vuln.cvss_score) >= 7 ? 'HIGH'
        : Number(vuln.cvss_score) >= 4 ? 'MEDIUM'
          : Number(vuln.cvss_score) > 0 ? 'LOW' : 'NONE';
    const affectedProduct = [{
      vendor: product.vendor,
      product: product.name,
      version: product.version,
      cpe: `cpe:2.3:a:cybershield_demo:${product.name.toLowerCase().replace(/[^a-z0-9]+/g, '_')}:${product.version}:*:*:*:*:*:*:*`,
      versions: []
    }];
    await client.query(
      `INSERT INTO vulnerability_intelligence
         (vuln_id, cve_id, source_name, severity, nvd_description, affected_products)
       VALUES ($1, $2, 'SYNTHETIC_DEMO', $3, $4, $5::jsonb)
       ON CONFLICT (vuln_id) DO NOTHING`,
      [
        vuln.vuln_id,
        vuln.cve_id,
        severity,
        '[SYNTHETIC DEMO ONLY] Generated demonstration data; not sourced from NVD.',
        JSON.stringify(affectedProduct)
      ]
    );
    const intelligence = await client.query(
      'SELECT intelligence_id, source_name FROM vulnerability_intelligence WHERE vuln_id = $1',
      [vuln.vuln_id]
    );
    if (intelligence.rowCount) {
      if (intelligence.rows[0].source_name === 'SYNTHETIC_DEMO') {
        await client.query(
          `INSERT INTO vulnerability_software_match
             (intelligence_id, software_id, match_type, evidence, source, analyst_verified)
           VALUES ($1, $2, 'EXACT', $3::jsonb, 'SYNTHETIC_DEMO', FALSE)
           ON CONFLICT (intelligence_id, software_id) DO NOTHING`,
          [
            intelligence.rows[0].intelligence_id,
            product.software_id,
            JSON.stringify({
              reason: 'Synthetic demonstration CPE version evidence.',
              cpes: affectedProduct
            })
          ]
        );
      }
    }
  }

  return { assets: assets.rows, software: software.rows, vulnerabilities: vulnerabilities.rows };
}

async function createScenarioIncidents(client, entities) {
  const users = await client.query(
    `SELECT u.user_id, r.role_name FROM user_account u
     JOIN role r ON r.role_id = u.role_id
     WHERE u.email LIKE 'demo.user%@cybershield.test'`
  );
  const analystId = users.rows.find((row) => row.role_name === 'Security Analyst')?.user_id;
  const responderId = users.rows.find((row) => row.role_name === 'Incident Responder')?.user_id;
  if (!analystId || !responderId) throw new Error('Demo analyst and responder accounts are required for linked scenarios.');

  const techniques = await client.query(
    `SELECT technique_id, attack_id FROM technique
     WHERE attack_id = ANY($1::text[])`,
    [SCENARIOS.flatMap((scenario) => scenario.attack_ids)]
  );
  const techniqueIds = new Map(techniques.rows.map((row) => [row.attack_id, row.technique_id]));
  const indicators = await client.query(
    `SELECT indicator_id, type, value FROM indicator
     WHERE value = ANY($1::text[]) ORDER BY array_position($1::text[], value)`,
    [Array.from({ length: 75 }, (_value, index) => makeIndicator(index + 1).value)]
  );
  const actors = await client.query(
    `SELECT actor_id, name FROM threat_actor
     WHERE description LIKE 'CyberShield synthetic demo:%' ORDER BY name`
  );
  if (entities.assets.length < 3 || entities.software.length < 3 || indicators.rowCount < 5
    || actors.rowCount < 5 || SCENARIOS.some((scenario) => scenario.attack_ids.some((id) => !techniqueIds.has(id)))) {
    throw new Error('Not enough synthetic assets, indicators, actors, or techniques to create all linked scenarios.');
  }

  let total = await scalar(client, 'SELECT COUNT(*) AS count FROM incident');
  let demo = await scalar(
    client,
    "SELECT COUNT(*) AS count FROM incident WHERE source = 'CyberShield Synthetic Demo'"
  );
  for (let index = 1; index <= 300 && (total < TARGETS.incidents || demo < 5); index += 1) {
    const scenario = SCENARIOS[(index - 1) % SCENARIOS.length];
    const title = `CS-DEMO-${scenario.code}-${pad(index)}: ${scenario.title}`;
    const detectedAt = new Date(Date.parse('2026-10-01T00:00:00.000Z') + (index % 60) * 86_400_000);
    const createdAt = new Date(detectedAt.getTime() + 30 * 60 * 1000);
    const inserted = await client.query(
      `INSERT INTO incident
         (title, description, category, severity, status, source, created_at, detected_at, created_by, assigned_to)
       SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
       WHERE NOT EXISTS (
         SELECT 1 FROM incident WHERE source = $6 AND title = $1
       )
       RETURNING incident_id`,
      [
        title,
        scenario.description,
        scenario.category,
        scenario.severity,
        ['OPEN', 'INVESTIGATING', 'RESOLVED', 'CLOSED'][(index - 1) % 4],
        DEMO_SOURCE,
        createdAt,
        detectedAt,
        analystId,
        responderId
      ]
    );
    if (inserted.rowCount) {
      total += 1;
      demo += 1;
    }
  }
  if (total < TARGETS.incidents || demo < 5) {
    throw new Error('Unable to create the requested synthetic incident scenarios without overwriting existing rows.');
  }

  const incidents = await client.query(
    `SELECT incident_id, title, detected_at FROM incident
     WHERE source = $1 ORDER BY title`,
    [DEMO_SOURCE]
  );
  for (const incident of incidents.rows) {
    const scenario = SCENARIOS.find((item) => incident.title.includes(`CS-DEMO-${item.code}-`));
    if (!scenario) continue;
    const scenarioIndex = SCENARIOS.indexOf(scenario);
    const assetCount = scenario.code === 'RANSOMWARE' ? 3 : scenario.code === 'DATA_EXPOSURE' ? 2 : 1;
    const offset = (Number(incident.incident_id) + scenarioIndex) % entities.assets.length;
    for (let index = 0; index < assetCount; index += 1) {
      const asset = entities.assets[(offset + index) % entities.assets.length];
      await client.query(
        `INSERT INTO incident_asset (incident_id, asset_id, impact_type, affected_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
        [incident.incident_id, asset.asset_id, scenario.impact_type, incident.detected_at]
      );
    }

    const indicator = indicators.rows[scenarioIndex];
    await client.query(
      `INSERT INTO incident_indicator (incident_id, indicator_id, observed_at, observation_context)
       VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
      [incident.incident_id, indicator.indicator_id, incident.detected_at, scenario.description]
    );
    const actor = actors.rows[scenarioIndex % actors.rowCount];
    await client.query(
      `INSERT INTO actor_indicator (actor_id, indicator_id, relationship_type, confidence)
       VALUES ($1, $2, 'USES', $3) ON CONFLICT DO NOTHING`,
      [actor.actor_id, indicator.indicator_id, 70 + (scenarioIndex * 5)]
    );

    for (const attackId of scenario.attack_ids) {
      await client.query(
        `INSERT INTO incident_technique (incident_id, technique_id, confidence, source)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
        [
          incident.incident_id,
          techniqueIds.get(attackId),
          70 + (scenarioIndex * 5),
          'Synthetic demonstration mapping; analyst review required.'
        ]
      );
    }
  }
  return incidents.rows;
}

async function ensureResponseActions(client, incidents, users) {
  const responders = users.filter((user) => user.role_name === 'Incident Responder');
  if (!incidents.length || !responders.length) throw new Error('Demo incidents and responders are required for response actions.');
  let total = await scalar(client, 'SELECT COUNT(*) AS count FROM response_action');
  let demo = await scalar(client, "SELECT COUNT(*) AS count FROM response_action WHERE description LIKE 'CS-DEMO:%'");
  const scenarios = new Map(SCENARIOS.map((scenario) => [scenario.code, scenario]));
  for (let index = 1; index <= 500 && (total < TARGETS.response_actions || demo < 75); index += 1) {
    const incident = incidents[(index - 1) % incidents.length];
    const scenario = [...scenarios.values()].find((item) => incident.title.includes(`CS-DEMO-${item.code}-`)) || SCENARIOS[0];
    const actionType = scenario.response_types[(index - 1) % scenario.response_types.length];
    const key = `CS-DEMO:${pad(index, 4)}`;
    const result = await client.query(
      `INSERT INTO response_action (incident_id, responder_id, action_type, description, status, performed_at)
       SELECT $1, $2, $3, $4, $5, $6
       WHERE NOT EXISTS (SELECT 1 FROM response_action WHERE description = $4)
       RETURNING action_id`,
      [
        incident.incident_id,
        responders[(index - 1) % responders.length].user_id,
        actionType,
        `${key} ${scenario.code}: ${actionType.replace(/_/g, ' ').toLowerCase()} documented for the synthetic demonstration.`,
        ['COMPLETED', 'IN_PROGRESS', 'PLANNED'][(index - 1) % 3],
        new Date(SEED_EPOCH - (index % 120) * 3_600_000)
      ]
    );
    if (result.rowCount) {
      total += 1;
      demo += 1;
    }
  }
  if (total < TARGETS.response_actions || demo < 75) {
    throw new Error('Unable to create enough response actions without overwriting existing rows.');
  }
}

async function ensureAuditLogs(client, incidents, users) {
  let total = await scalar(client, 'SELECT COUNT(*) AS count FROM audit_log');
  let demo = await scalar(
    client,
    "SELECT COUNT(*) AS count FROM audit_log WHERE details->>'demo_seed_key' LIKE 'cs-demo-%'"
  );
  for (let index = 1; index <= 1000 && (total < TARGETS.audit_logs || demo < 200); index += 1) {
    const incident = incidents[(index - 1) % incidents.length];
    const user = users[(index - 1) % users.length];
    const key = `cs-demo-audit-${pad(index, 4)}`;
    const details = {
      source: DEMO_SOURCE,
      demo_seed_key: key,
      scenario: incident.title,
      note: 'Synthetic demonstration activity; not a real incident response.'
    };
    const result = await client.query(
      `INSERT INTO audit_log (user_id, entity_name, entity_id, action, timestamp, details)
       SELECT $1, 'incident', $2, $3, $4, $5::jsonb
       WHERE NOT EXISTS (SELECT 1 FROM audit_log WHERE details->>'demo_seed_key' = $6)
       RETURNING audit_id`,
      [
        user.user_id,
        String(incident.incident_id),
        ['INCIDENT_REVIEWED', 'EVIDENCE_LINKED', 'STATUS_UPDATED', 'RESPONSE_RECORDED'][(index - 1) % 4],
        new Date(SEED_EPOCH - (index % 180) * 3_600_000),
        JSON.stringify(details),
        key
      ]
    );
    if (result.rowCount) {
      total += 1;
      demo += 1;
    }
  }
  if (total < TARGETS.audit_logs || demo < 200) {
    throw new Error('Unable to create enough audit records without overwriting existing rows.');
  }
}

async function seedPostgres(pool, demoUserPassword) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('SELECT pg_advisory_xact_lock(3520530701)');
    await ensureRoles(client);
    await ensureUsers(client, demoUserPassword);
    await ensureAssets(client);
    await ensureSoftware(client);
    await ensureVulnerabilities(client);
    await ensureIndicators(client);
    await ensureActors(client);
    await ensureTechniques(client);
    const entities = await linkSoftwareAndVulnerabilities(client);
    const incidents = await createScenarioIncidents(client, entities);
    const users = await client.query(
      `SELECT u.user_id, r.role_name FROM user_account u
       JOIN role r ON r.role_id = u.role_id
       WHERE u.email LIKE 'demo.user%@cybershield.test' ORDER BY u.email`
    );
    await ensureResponseActions(client, incidents, users.rows);
    await ensureAuditLogs(client, incidents, users.rows);
    await client.query('COMMIT');
    return { incidents: incidents.length, demo_users: users.rowCount };
  } catch (error) {
    await client.query('ROLLBACK');
    throw error;
  } finally {
    client.release();
  }
}

async function seedMongo(database, pool) {
  await database.collection('threat_indicators').createIndex({ indicator: 1 }, { unique: true });
  await database.collection('threat_actors').createIndex({ name: 1 }, { unique: true });
  await database.collection('threat_reports').createIndex({ report_id: 1 }, { unique: true });

  const indicatorCandidates = Array.from({ length: 250 }, (_value, index) => makeIndicator(index + 1).value);
  const indicators = await pool.query(
    `SELECT indicator_id, type, value, confidence, first_seen, last_seen FROM indicator
     WHERE value = ANY($1::text[]) ORDER BY array_position($1::text[], value)`,
    [indicatorCandidates]
  );
  const actorRows = await pool.query(
    `SELECT name, description, confidence FROM threat_actor
     WHERE description LIKE 'Synthetic %'
        OR description LIKE 'CyberShield synthetic demo:%'
     ORDER BY name`
  );
  const techniqueRows = await pool.query(
    'SELECT attack_id FROM technique ORDER BY attack_id LIMIT 60'
  );
  const actorNames = actorRows.rows.map((actor) => actor.name);
  const attackIds = techniqueRows.rows.map((row) => row.attack_id);
  const indicatorDocs = indicators.rows.slice(0, TARGETS.mongo_indicators).map((row, index) => ({
    indicator: row.value,
    type: row.type,
    malicious: true,
    confidence: Math.max(40, Math.min(100, Number(row.confidence))),
    threat_actor: actorNames[index % Math.max(1, actorNames.length)] || 'CyberShield Demo Actor 001',
    techniques: attackIds.slice(index % Math.max(1, attackIds.length), (index % Math.max(1, attackIds.length)) + 2),
    tags: ['synthetic-demo', ['ransomware', 'phishing', 'account-access', 'malware', 'data-exposure'][index % 5]],
    source: DEMO_SOURCE,
    first_seen: row.first_seen,
    last_seen: row.last_seen
  }));
  for (let index = 1; indicatorDocs.length < TARGETS.mongo_indicators; index += 1) {
    indicatorDocs.push({
      indicator: `demo-feed-${pad(index)}.example.test`,
      type: 'DOMAIN',
      malicious: true,
      confidence: 55 + (index % 45),
      threat_actor: actorNames[index % Math.max(1, actorNames.length)] || 'CyberShield Demo Actor 001',
      techniques: attackIds.slice(index % Math.max(1, attackIds.length), (index % Math.max(1, attackIds.length)) + 2),
      tags: ['synthetic-demo', 'threat-intelligence'],
      source: DEMO_SOURCE,
      first_seen: new Date(SEED_EPOCH - 30 * 86_400_000),
      last_seen: new Date(SEED_EPOCH - (index % 14) * 86_400_000)
    });
  }
  for (const document of indicatorDocs) {
    await database.collection('threat_indicators').updateOne(
      { indicator: document.indicator },
      { $setOnInsert: document },
      { upsert: true }
    );
  }

  for (const actor of actorRows.rows) {
    const document = {
      name: actor.name,
      aliases: [],
      motivation: 'Synthetic scenario attribution for demonstration only.',
      confidence: Number(actor.confidence),
      techniques: attackIds.slice(0, 3),
      source: DEMO_SOURCE,
      description: actor.description
    };
    await database.collection('threat_actors').updateOne(
      { name: actor.name },
      { $setOnInsert: document },
      { upsert: true }
    );
  }

  for (let index = 0; index < SCENARIOS.length; index += 1) {
    const scenario = SCENARIOS[index];
    const indicator = indicatorDocs[index];
    const actorName = actorNames[index % Math.max(1, actorNames.length)] || 'CyberShield Demo Actor 001';
    const reportId = `CS-DEMO-${scenario.code}-REPORT`;
    const report = {
      report_id: reportId,
      title: `[SYNTHETIC DEMO] ${scenario.title}`,
      published_at: new Date(Date.parse('2026-11-01T00:00:00.000Z') + index * 86_400_000),
      severity: scenario.severity,
      indicators: [indicator.indicator],
      threat_actor: actorName,
      threat_actors: [actorName],
      techniques: scenario.attack_ids,
      source: DEMO_SOURCE,
      summary: `${scenario.description} This fictional report is generated for CyberShield presentation and is not real threat intelligence.`
    };
    await database.collection('threat_reports').updateOne(
      { report_id: reportId },
      { $setOnInsert: report },
      { upsert: true }
    );
  }

  return {
    indicators: await database.collection('threat_indicators').countDocuments(),
    actors: await database.collection('threat_actors').countDocuments(),
    reports: await database.collection('threat_reports').countDocuments()
  };
}

async function main(args = process.argv.slice(2)) {
  const { apply } = parseSeedArguments(args);
  const { mongoUri, postgres } = require('../src/config');
  const demoUserPassword = apply
    ? requireDemoUserPassword(process.env.DEMO_USER_PASSWORD)
    : null;
  if (apply) assertLocalDemoTarget(postgres, mongoUri);
  const pool = new Pool({ ...postgres, max: 2, connectionTimeoutMillis: 5000 });
  const mongo = new MongoClient(mongoUri, { serverSelectionTimeoutMS: 5000 });
  try {
    await mongo.connect();
    const database = mongo.db();
    await database.command({ ping: 1 });
    const counts = await readPostgresCounts(pool);
    const mongoCounts = {
      mongo_indicators: await database.collection('threat_indicators').countDocuments(),
      mongo_actors: await database.collection('threat_actors').countDocuments(),
      mongo_reports: await database.collection('threat_reports').countDocuments()
    };
    console.table(getSeedPlan({ ...counts, mongo_indicators: mongoCounts.mongo_indicators }));
    console.log('Current MongoDB documents:', mongoCounts);
    if (!apply) {
      console.log('Dry run only. No database records were written. Use --apply to add missing synthetic records.');
      return;
    }

    const postgresResult = await seedPostgres(pool, demoUserPassword);
    const mongoResult = await seedMongo(database, pool);
    console.log('Synthetic demo seeding completed:', { postgres: postgresResult, mongodb: mongoResult });
    console.log('PostgreSQL and MongoDB do not share a transaction; rerunning is safe if a store was interrupted.');
  } finally {
    await pool.end();
    await mongo.close();
  }
}

if (require.main === module) {
  main().catch((error) => {
    const stage = error.code === '28P01'
      ? 'PostgreSQL authentication failed (28P01). No seed changes were made.'
      : error.code === 'ECONNREFUSED'
        ? 'A database service refused the connection. No seed changes were made.'
        : 'Demo seeding stopped; no environment values were logged.';
    console.error(stage, error.code || error.name || 'ERROR');
    process.exitCode = 1;
  });
}

module.exports = {
  DEMO_SOURCE,
  SCENARIOS,
  TARGETS,
  assertLocalDemoTarget,
  getSeedPlan,
  makeIndicator,
  parseSeedArguments,
  requireDemoUserPassword
};
