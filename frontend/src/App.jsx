import React, { useEffect, useMemo, useState } from 'react';
import { Activity, AlertTriangle, BarChart3, Bell, Boxes, ChevronRight, ClipboardList, Database, FileSearch, LogOut, Menu, Network, Plus, Search, ShieldCheck, Users, X } from 'lucide-react';
import { BarChart, Bar, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ReactFlow, Background, Controls, MarkerType } from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import { login, request } from './api';
import './sortable-header.css';
import { nextVulnerabilitySort, vulnerabilitySortKeys } from './vulnerabilitySorting';

const nav = [
  ['Overview', Activity], ['Incidents', AlertTriangle], ['Assets', Boxes], ['Vulnerabilities', ShieldCheck], ['Threat intelligence', Network], ['Analytics', BarChart3], ['Audit logs', ClipboardList]
];
const incidentCategories = ['Malware', 'Phishing', 'Ransomware', 'Unauthorized Access', 'Data Breach', 'Denial of Service', 'Social Engineering', 'Suspicious Network Activity', 'Insider Threat', 'Other'];
const severityClass = (value) => `badge ${String(value).toLowerCase()}`;
const fmt = (value) => value ? new Date(value).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '—';

function Login({ onLogin }) {
  const [email, setEmail] = useState(import.meta.env.DEV ? 'avery.shah@cybershield.test' : '');
  const [password, setPassword] = useState(import.meta.env.DEV ? 'password' : '');
  const [error, setError] = useState(''); const [pending, setPending] = useState(false);
  async function submit(event) { event.preventDefault(); setPending(true); setError(''); try { onLogin(await login(email, password)); } catch (err) { setError(err.message); } finally { setPending(false); } }
  return <main className="login"><div className="login-scrim" /><section className="login-panel"><div className="brand"><ShieldCheck size={24} /><span>CyberShield</span></div><div className="login-copy"><p className="eyebrow">INCIDENT CORRELATION PLATFORM</p><h1>Investigation, connected.</h1><p>Operational intelligence for the moments that matter.</p></div><form onSubmit={submit}><label>Email<input value={email} onChange={(e) => setEmail(e.target.value)} type="email" autoComplete="email" /></label><label>Password<input value={password} onChange={(e) => setPassword(e.target.value)} type="password" autoComplete="current-password" /></label>{error && <p className="form-error">{error}</p>}<button className="primary wide" disabled={pending}>{pending ? 'Signing in…' : 'Sign in'}<ChevronRight size={17} /></button></form><p className="login-foot">Synthetic demo environment</p></section></main>;
}

function Metric({ label, value, tone, icon: Icon }) { return <section className={`metric ${tone || ''}`}><div><p>{label}</p><strong>{value ?? '—'}</strong></div><span className="metric-icon"><Icon size={20} /></span></section>; }
function Empty({ text }) { return <div className="empty">{text}</div>; }

function Overview({ data, incidents, chooseIncident }) {
  const bars = data?.incidents_by_severity?.map((item) => ({ ...item, fill: ({ LOW: '#4fa5da', MEDIUM: '#e4b04a', HIGH: '#e8784d', CRITICAL: '#db5360' })[item.severity] })) || [];
  return <><header className="page-head"><div><p className="eyebrow">SECURITY OPERATIONS</p><h2>Situation overview</h2><p>Live incident, asset, and vulnerability telemetry.</p></div><span className="live"><i />Live data</span></header><section className="metrics"><Metric label="Total incidents" value={data?.total_incidents} icon={AlertTriangle}/><Metric label="Open investigations" value={data?.open_incidents} tone="amber" icon={Activity}/><Metric label="Critical incidents" value={data?.critical_incidents} tone="coral" icon={Bell}/><Metric label="Managed assets" value={data?.total_assets} tone="teal" icon={Database}/></section><section className="dashboard-grid"><div className="panel chart-panel"><div className="panel-head"><div><h3>Incident severity</h3><p>Current investigation distribution</p></div></div><ResponsiveContainer width="100%" height={238}><BarChart data={bars} margin={{ left: -20, right: 10 }}><XAxis dataKey="severity" tickLine={false} axisLine={false}/><YAxis allowDecimals={false} tickLine={false} axisLine={false}/><Tooltip cursor={{ fill: '#f4f7f8' }}/><Bar dataKey="count" radius={[3,3,0,0]}>{bars.map((bar) => <Cell key={bar.severity} fill={bar.fill}/>)}</Bar></BarChart></ResponsiveContainer></div><div className="panel technique-panel"><div className="panel-head"><div><h3>Common techniques</h3><p>MITRE ATT&CK observations</p></div></div>{data?.common_techniques?.slice(0,5).map((item) => <div className="tech-row" key={item.attack_id}><div><strong>{item.attack_id}</strong><span>{item.name}</span></div><b>{item.count}</b></div>)}</div></section><section className="panel table-panel"><div className="panel-head"><div><h3>Recent incidents</h3><p>Prioritized by detection time</p></div><button className="text-button" onClick={() => chooseIncident(null)}>View all <ChevronRight size={15}/></button></div><IncidentTable rows={incidents?.slice(0,6)} onSelect={chooseIncident}/></section></>;
}

function IncidentTable({ rows, onSelect }) { return rows?.length ? <div className="table-wrap"><table><thead><tr><th>Incident</th><th>Severity</th><th>Status</th><th>Detected</th><th>Assigned</th></tr></thead><tbody>{rows.map((row) => <tr key={row.incident_id}><td><button className="incident-link" onClick={() => onSelect(row.incident_id)}><strong>INC-{String(row.incident_id).padStart(4,'0')}</strong><span>{row.title}</span></button></td><td><span className={severityClass(row.severity)}>{row.severity}</span></td><td><span className="status">{row.status.replace('_',' ')}</span></td><td>{fmt(row.detected_at)}</td><td>{row.assigned_to_name || 'Unassigned'}</td></tr>)}</tbody></table></div> : <Empty text="No incidents found."/>; }

function Incidents({ rows, users, reload, onSelect, onReport }) {
  const initialFilters = { search: '', severity: '', status: '', assigned_to: '', start_date: '', end_date: '', sort: 'newest' };
  const [filters, setFilters] = useState(initialFilters);
  const update = (field) => (event) => setFilters((current) => ({ ...current, [field]: event.target.value }));
  const query = useMemo(() => {
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([key, value]) => value && params.set(key, value));
    return params.toString();
  }, [filters]);
  useEffect(() => { reload(query); }, [query]);
  const reset = () => setFilters(initialFilters);
  const statusLabel = { PENDING_REVIEW: 'Pending Review', OPEN: 'Open', INVESTIGATING: 'Investigating', RESOLVED: 'Resolved', CLOSED: 'Closed' };
  return <><header className="page-head"><div><p className="eyebrow">INCIDENT QUEUE</p><h2>Investigations</h2><p>Search, prioritize, and open connected evidence.</p></div><div className="page-actions"><button className="primary" onClick={onReport}><Plus size={17}/>Report new incident</button><button className="icon-button" title="Refresh incidents" onClick={() => reload(query)}><Activity size={18}/></button></div></header><section className="panel filter-panel"><div className="panel-head"><div><h3>Sort &amp; Filter</h3><p>Refine the incident queue using any combination of filters.</p></div><button className="text-button" onClick={reset}>Reset All</button></div><div className="filter-controls"><label className="search filter-search"><Search size={17}/><input placeholder="Search incidents" value={filters.search} onChange={update('search')}/></label><label>Severity<select value={filters.severity} onChange={update('severity')}><option value="">All</option>{['LOW','MEDIUM','HIGH','CRITICAL'].map((value) => <option key={value} value={value}>{value[0] + value.slice(1).toLowerCase()}</option>)}</select></label><label>Status<select value={filters.status} onChange={update('status')}><option value="">All</option>{Object.entries(statusLabel).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label><label>Assigned To<select value={filters.assigned_to} onChange={update('assigned_to')}><option value="">All</option><option value="unassigned">Unassigned</option>{users?.map((user) => <option key={user.user_id} value={user.user_id}>{user.name}</option>)}</select></label><label>Start date<input type="date" value={filters.start_date} onChange={update('start_date')}/></label><label>End date<input type="date" value={filters.end_date} onChange={update('end_date')}/></label><label>Sort By<select value={filters.sort} onChange={update('sort')}><option value="newest">Newest detected</option><option value="oldest">Oldest detected</option><option value="severity_desc">Highest severity</option><option value="severity_asc">Lowest severity</option><option value="title_asc">Incident title (A–Z)</option><option value="title_desc">Incident title (Z–A)</option></select></label></div><div className="filter-summary">{rows?.length ?? 0} incident{rows?.length === 1 ? '' : 's'} matching filters</div></section><section className="panel table-panel"><IncidentTable rows={rows} onSelect={onSelect}/></section></>;
}

function ReportIncident({ token, assets, onCancel, onCreated }) {
  const [form, setForm] = useState({
    title: '', category: 'Other', severity: 'MEDIUM', description: '',
    detected_at: new Date(Date.now() - 60000).toISOString().slice(0, 16),
    asset_id: '', source: '', indicators: '', additional_notes: ''
  });
  const [error, setError] = useState(''); const [pending, setPending] = useState(false); const [success, setSuccess] = useState('');
  const [classification, setClassification] = useState(null); const [classifying, setClassifying] = useState(false); const [classificationError, setClassificationError] = useState('');
  const update = (field) => (event) => {
    setForm((current) => ({ ...current, [field]: event.target.value }));
    if (field === 'title' || field === 'description') {
      setClassification(null);
      setClassificationError('');
    }
  };
  async function classify() {
    setClassificationError('');
    setClassification(null);
    if (!form.title.trim() || !form.description.trim()) {
      setClassificationError('Enter an incident title and description before requesting a suggestion.');
      return;
    }
    setClassifying(true);
    try {
      setClassification(await request('/nlp/classify', token, {
        method: 'POST',
        body: JSON.stringify({ title: form.title.trim(), description: form.description.trim() })
      }));
    } catch (err) {
      setClassificationError(err.message);
    } finally {
      setClassifying(false);
    }
  }
  async function submit(event) {
    event.preventDefault(); setError(''); setSuccess('');
    if (!form.title.trim() || !form.description.trim() || !form.detected_at) {
      setError('Title, description, and occurrence time are required.'); return;
    }
    if (form.description.trim().length < 10) { setError('Description must be at least 10 characters.'); return; }
    const indicators = form.indicators.split(/[\n,]+/).map((value) => value.trim()).filter(Boolean);
    setPending(true);
    try {
      const created = await request('/incidents', token, {
        method: 'POST',
        body: JSON.stringify({
          title: form.title.trim(), category: form.category, severity: form.severity,
          description: form.description.trim(), detected_at: new Date(form.detected_at).toISOString(),
          ...(form.asset_id ? { asset_id: Number(form.asset_id) } : {}),
          ...(form.source.trim() ? { source: form.source.trim() } : {}),
          ...(indicators.length ? { indicators } : {}),
          ...(form.additional_notes.trim() ? { additional_notes: form.additional_notes.trim() } : {})
        })
      });
      setSuccess(`Incident INC-${String(created.incident_id).padStart(4, '0')} was reported successfully.`);
      window.setTimeout(() => onCreated(created.incident_id), 700);
    } catch (err) { setError(err.message); } finally { setPending(false); }
  }
  return <><button className="back" onClick={onCancel}>← Back to investigations</button><header className="page-head compact"><div><p className="eyebrow">INCIDENT REPORTING</p><h2>Report new incident</h2><p>Capture the initial facts so authorised analysts can investigate and respond.</p></div><span className="status">Initial status: OPEN</span></header><form className="panel report-form" onSubmit={submit}><div className="form-grid"><label>Incident title<input value={form.title} onChange={update('title')} maxLength="200" required /></label><label>Category<select value={form.category} onChange={update('category')}>{incidentCategories.map((value) => <option key={value}>{value}</option>)}</select></label><label>Severity<select value={form.severity} onChange={update('severity')}>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((value) => <option key={value}>{value}</option>)}</select></label><label>Date and time of occurrence<input type="datetime-local" value={form.detected_at} onChange={update('detected_at')} required /></label><label>Affected asset<select value={form.asset_id} onChange={update('asset_id')}><option value="">No specific asset</option>{assets?.map((asset) => <option key={asset.asset_id} value={asset.asset_id}>{asset.hostname} — {asset.ip_address}</option>)}</select></label><label>Incident source or detection method<input value={form.source} onChange={update('source')} maxLength="120" placeholder="e.g. Email report, EDR, SIEM" /></label></div><label>Detailed description<textarea value={form.description} onChange={update('description')} maxLength="10000" rows="6" required placeholder="Describe what happened, who or what was affected, and the evidence observed." /></label><section className="nlp-classifier"><div><strong>ML category suggestion</strong><p>Optional analyst assistance. It never changes category or severity automatically.</p></div><button type="button" className="text-button" onClick={classify} disabled={classifying}>{classifying ? 'Analyzing…' : 'Analyze description'}</button>{classificationError && <p className="form-error report-error">{classificationError}</p>}{classification && <div className="nlp-suggestion"><p><strong>{classification.predicted_category}</strong> · {Math.round(classification.confidence * 100)}% model confidence</p>{classification.manual_review_required && <p className="form-error">Low confidence: review the narrative and select a category manually.</p>}<p className="nlp-keywords">Keywords: {classification.extracted_keywords.join(' · ') || 'No explanatory keywords found'}</p><p className="nlp-severity">{classification.suggested_severity ? `Preliminary severity: ${classification.suggested_severity} — ${classification.severity_explanation}` : classification.severity_explanation}</p><div className="nlp-actions"><button type="button" className="text-button" onClick={() => setForm((current) => ({ ...current, category: classification.predicted_category }))}>Use suggested category</button>{classification.suggested_severity && <button type="button" className="text-button" onClick={() => setForm((current) => ({ ...current, severity: classification.suggested_severity }))}>Use severity suggestion</button>}</div><small>{classification.confidence_note}</small></div>}</section><label>Indicators of compromise<textarea value={form.indicators} onChange={update('indicators')} rows="4" placeholder="One IP, URL, domain, or file hash per line" /></label><label>Additional investigation notes<textarea value={form.additional_notes} onChange={update('additional_notes')} maxLength="10000" rows="4" placeholder="Context for the responding security team (optional)" /></label>{error && <p className="form-error report-error">{error}</p>}{success && <p className="form-success">{success}</p>}<div className="report-actions"><button type="button" className="text-button" onClick={onCancel}>Cancel</button><button type="submit" className="primary" disabled={pending}>{pending ? 'Submitting…' : 'Submit incident report'}<ChevronRight size={17}/></button></div></form></>;
}

function Investigation({ token, incidentId, onBack, onOpen }) {
  const [data, setData] = useState(null); const [nlp, setNlp] = useState(null); const [error, setError] = useState('');
  useEffect(() => {
    if (!incidentId) return;
    setData(null); setNlp(null); setError('');
    request(`/incidents/${incidentId}/correlation`, token).then((result) => {
      setData(result);
      return request('/nlp/analyze', token, { method: 'POST', body: JSON.stringify({ title: result.investigation.incident.title, description: result.investigation.incident.description }) });
    }).then(setNlp).catch((err) => setError(err.message));
  }, [incidentId, token]);
  if (error) return <Empty text={error}/>; if (!data) return <Empty text="Loading investigation…"/>;
  const i = data.investigation.incident;
  return <><button className="back" onClick={onBack}>← Back to investigations</button><header className="page-head compact"><div><p className="eyebrow">INC-{String(i.incident_id).padStart(4,'0')}</p><h2>{i.title}</h2><p>{i.description}</p><div className="incident-meta"><span>{i.category}</span>{i.source && <span>Source: {i.source}</span>}{i.additional_notes && <span>Notes: {i.additional_notes}</span>}</div></div><div className="head-badges"><span className={severityClass(i.severity)}>{i.severity}</span><span className="status">{i.status}</span></div></header><section className="finding-grid">{data.findings.map((item) => <article className="finding" key={item.rule}><AlertTriangle size={17}/><div><strong>{item.rule.replaceAll('_',' ')}</strong><p>{item.message}</p></div></article>)}</section><section className="investigation-grid"><Evidence title="Affected assets" icon={Boxes} items={data.investigation.assets.map((asset) => <div className="evidence-row" key={asset.asset_id}><strong>{asset.hostname}</strong><span>{asset.impact_type} · {asset.vulnerabilities.length} vulnerabilities</span></div>)}/><Evidence title="Indicators & intelligence" icon={Network} items={data.investigation.indicators.map((indicator) => <div className="evidence-row" key={indicator.indicator_id}><strong>{indicator.type}</strong><span className="mono">{indicator.value}</span></div>)}/><Evidence title="MITRE techniques" icon={FileSearch} items={data.investigation.techniques.map((technique) => <div className="evidence-row" key={technique.technique_id}><strong>{technique.attack_id} · {technique.name}</strong><span>{technique.tactic}</span></div>)}/><Evidence title="Response actions" icon={ShieldCheck} items={data.investigation.response_actions.map((action) => <div className="evidence-row" key={action.action_id}><strong>{action.action_type}</strong><span>{action.status} · {action.responder_name || 'Unassigned'}</span></div>)}/></section><section className="analysis-grid"><IncidentGraph investigation={data.investigation}/><NlpPanel data={nlp}/></section><section className="panel table-panel"><div className="panel-head"><div><h3>Related incidents</h3><p>Shared asset or indicator relationships</p></div></div><IncidentTable rows={data.investigation.related_incidents} onSelect={onOpen}/></section></>;
}

function NlpPanel({ data }) { return <section className="panel nlp-panel"><div className="panel-head"><div><h3><FileSearch size={17}/>Analyst assistance</h3><p>Rule-based suggestions; analyst confirmation required.</p></div></div>{data ? <div className="nlp-body"><div><span>Suggested category</span><strong>{data.suggested_category}</strong></div><div><span>Suggested severity</span><b className={severityClass(data.suggested_severity)}>{data.suggested_severity}</b></div><div><span>Suggested MITRE</span><p>{data.suggested_techniques.join(' · ') || 'No technique suggestion'}</p></div><div><span>Extracted indicators</span><p className="mono">{data.extracted_indicators.join(' · ') || 'None detected'}</p></div></div> : <Empty text="Analyzing incident narrative…"/>}</section>; }

function IncidentGraph({ investigation }) {
  const nodes = [{ id: 'incident', position: { x: 0, y: 110 }, data: { label: `INCIDENT\n${investigation.incident.title}` }, className: 'graph-incident' }];
  const edges = []; const add = (id, label, x, y, parent, kind) => { nodes.push({ id, position: { x, y }, data: { label }, className: `graph-${kind}` }); edges.push({ id: `${parent}-${id}`, source: parent, target: id, markerEnd: { type: MarkerType.ArrowClosed }, animated: kind === 'intel' }); };
  investigation.assets.slice(0, 2).forEach((asset, index) => add(`asset-${asset.asset_id}`, `ASSET\n${asset.hostname}`, 290, index * 100, 'incident', 'asset'));
  investigation.indicators.slice(0, 2).forEach((indicator, index) => add(`indicator-${indicator.indicator_id}`, `INDICATOR\n${indicator.type}`, 290, 230 + index * 80, 'incident', 'indicator'));
  investigation.techniques.slice(0, 2).forEach((technique, index) => add(`technique-${technique.technique_id}`, `MITRE\n${technique.attack_id}`, 560, index * 100, 'incident', 'technique'));
  investigation.threat_intelligence.slice(0, 1).forEach((item) => add('intel-0', `THREAT INTEL\n${item.threat_actor}`, 560, 250, 'incident', 'intel'));
  investigation.response_actions.slice(0, 1).forEach((action) => add(`response-${action.action_id}`, `RESPONSE\n${action.action_type}`, 560, 350, 'incident', 'response'));
  return <section className="panel graph-panel"><div className="panel-head"><div><h3><Network size={17}/>Relationship graph</h3><p>Investigation entities from live evidence.</p></div></div><div className="graph"><ReactFlow nodes={nodes} edges={edges} fitView nodesDraggable={false} nodesConnectable={false} elementsSelectable={false} proOptions={{ hideAttribution: true }}><Background gap={16} size={1}/><Controls showInteractive={false}/></ReactFlow></div></section>;
}
function Evidence({ title, icon: Icon, items }) { return <section className="panel evidence"><div className="panel-head"><div><h3><Icon size={17}/>{title}</h3></div></div>{items.length ? items : <Empty text="No related records."/>}</section>; }

function FilterPanel({ filters, setFilters, reset, children, count, label = 'records' }) {
  const update = (field) => (event) => setFilters((current) => ({ ...current, [field]: event.target.value }));
  return <section className="panel filter-panel"><div className="panel-head"><div><h3>Sort &amp; Filter</h3><p>Refine the {label} using any combination of filters.</p></div><button className="text-button" onClick={reset}>Reset All</button></div><div className="filter-controls">{React.Children.map(children, (child) => React.cloneElement(child, { update }))}</div><div className="filter-summary">{count ?? 0} {label} matching filters</div></section>;
}
function FilterField({ field, label, update, children, className = '' }) { return <label className={className}>{label}{children || <input value={field.value} onChange={update(field.name)} />}</label>; }
function Assets({ rows, users, reload, options }) {
  const initial = { search: '', asset_type: '', criticality: '', status: '', owner_user_id: '', sort: 'newest' };
  const [filters, setFilters] = useState(initial);
  const query = useMemo(() => { const params = new URLSearchParams(); Object.entries(filters).forEach(([key, value]) => value && params.set(key, value)); return params.toString(); }, [filters]);
  useEffect(() => { reload(query); }, [query]);
  return <><header className="page-head"><div><p className="eyebrow">ASSET INVENTORY</p><h2>Managed assets</h2><p>Ownership, exposure, and software coverage.</p></div></header><FilterPanel filters={filters} setFilters={setFilters} reset={() => setFilters(initial)} count={rows?.length} label="assets"><label className="search filter-search"><Search size={17}/><input placeholder="Search name, hostname, or IP" value={filters.search} onChange={(e) => setFilters((current) => ({ ...current, search: e.target.value }))}/></label><FilterField label="Asset Type"><select value={filters.asset_type} onChange={(e) => setFilters((current) => ({ ...current, asset_type: e.target.value }))}><option value="">All</option>{options.types.map((value) => <option key={value}>{value}</option>)}</select></FilterField><FilterField label="Criticality"><select value={filters.criticality} onChange={(e) => setFilters((current) => ({ ...current, criticality: e.target.value }))}><option value="">All</option>{['LOW','MEDIUM','HIGH','CRITICAL'].map((value) => <option key={value}>{value}</option>)}</select></FilterField><FilterField label="Status"><select value={filters.status} onChange={(e) => setFilters((current) => ({ ...current, status: e.target.value }))}><option value="">All</option>{options.statuses.map((value) => <option key={value}>{value}</option>)}</select></FilterField><FilterField label="Assigned User / Owner"><select value={filters.owner_user_id} onChange={(e) => setFilters((current) => ({ ...current, owner_user_id: e.target.value }))}><option value="">All</option><option value="unassigned">Unassigned</option>{users?.map((user) => <option key={user.user_id} value={user.user_id}>{user.name}</option>)}</select></FilterField><FilterField label="Sort By"><select value={filters.sort} onChange={(e) => setFilters((current) => ({ ...current, sort: e.target.value }))}><option value="newest">Newest First</option><option value="oldest">Oldest First</option><option value="name_asc">Asset Name A–Z</option><option value="name_desc">Asset Name Z–A</option><option value="criticality_desc">Highest Criticality</option><option value="criticality_asc">Lowest Criticality</option><option value="vulnerabilities_desc">Highest Vulnerability Count</option><option value="vulnerabilities_asc">Lowest Vulnerability Count</option></select></FilterField></FilterPanel><section className="panel table-panel"><div className="table-wrap"><table><thead><tr><th>Hostname</th><th>IP address</th><th>Type</th><th>Criticality</th><th>Software</th><th>Vulnerabilities</th></tr></thead><tbody>{rows?.map((a) => <tr key={a.asset_id}><td><strong>{a.hostname}</strong><span>{a.owner_name || 'Unassigned'}</span></td><td className="mono">{a.ip_address}</td><td>{a.asset_type}</td><td><span className={severityClass(a.criticality)}>{a.criticality}</span></td><td>{a.software_count}</td><td>{a.vulnerability_count}</td></tr>)}</tbody></table>{!rows?.length && <Empty text="No assets found."/>}</div></section></>;
}
function VulnerabilityDetail({ data, onBack }) {
  const metrics = data?.cvss_metrics ? Object.entries(data.cvss_metrics) : [];
  return <><button className="back" onClick={onBack}>← Back to vulnerabilities</button><header className="page-head compact"><div><p className="eyebrow">VULNERABILITY INTELLIGENCE</p><h2>{data?.cve_id}</h2><p>{data?.source_name || 'Seeded demonstration record'} · Last synced {fmt(data?.last_synced_at)}</p><p>CVSS {data?.cvss_score ?? '—'}</p></div><div className="head-badges"><span className={severityClass(data?.normalized_severity || 'UNRATED')}>{data?.normalized_severity || 'Unrated'}</span>{data?.is_kev && <span className="badge critical">CISA KEV</span>}</div></header><section className="investigation-grid"><section className="panel evidence"><div className="panel-head"><div><h3>Description</h3></div></div><div className="evidence-row"><span>{data?.description || 'No description available.'}</span></div></section><section className="panel evidence"><div className="panel-head"><div><h3>Source and CVSS</h3></div></div>{metrics.length ? metrics.map(([version, metric]) => <div className="evidence-row" key={version}><strong>{version} · {metric.normalizedSeverity || 'Unrated'} · {metric.baseScore ?? metric.cvssData?.baseScore ?? 'No score'}</strong><span>{metric.vectorString || metric.cvssData?.vectorString || 'No vector available.'}</span></div>) : <div className="evidence-row"><span>No CVSS metrics are available.</span></div>}</section></section><section className="investigation-grid"><section className="panel evidence"><div className="panel-head"><div><h3>Affected products and versions</h3></div></div>{data?.affected_products?.length ? data.affected_products.map((item, index) => <div className="evidence-row" key={`${item.cpe}-${index}`}><strong>{item.vendor}:{item.product}:{item.version}</strong><span>{item.cpe}</span></div>) : <Empty text="No affected products supplied."/>}</section><section className="panel evidence"><div className="panel-head"><div><h3>CWE and references</h3></div></div><div className="evidence-row"><strong>{data?.cwe_ids?.join(', ') || 'No CWE identifiers'}</strong>{data?.reference_urls?.map((reference) => <a href={reference.url} target="_blank" rel="noreferrer" key={reference.url}>{reference.url}</a>)}</div></section></section><section className="panel evidence"><div className="panel-head"><div><h3>Linked software records</h3></div></div>{data?.affected_software?.length ? data.affected_software.map((item) => <div className="evidence-row" key={item.software_id}><strong>{item.vendor}:{item.name} {item.version}</strong><span>{item.match_type ? `Match type: ${item.match_type}` : 'Existing software-vulnerability association'}</span></div>) : <Empty text="No linked software records."/>}</section>{data?.is_kev && <section className="panel evidence"><div className="panel-head"><div><h3>CISA KEV remediation</h3></div></div><div className="evidence-row"><strong>{data.kev_vulnerability_name}</strong><span>{data.kev_required_action || 'No remediation action supplied.'} Due: {data.kev_due_date || '—'}</span></div></section>}<section className="panel evidence"><div className="panel-head"><div><h3>Related assets</h3></div></div>{data?.related_assets?.length ? data.related_assets.map((asset) => <div className="evidence-row" key={asset.asset_id}><strong>{asset.hostname}</strong><span>{asset.ip_address} · {asset.status}</span></div>) : <Empty text="No confidently matched assets."/>}</section></>;
}
function Vulnerabilities({ rows, pagination, assets, software, reload, syncStatus, onSelect, onSync, canSync }) {
  const initial = { search: '', severity: '', status: '', software_id: '', asset_id: '' };
  const [filters, setFilters] = useState(initial);
  const [sorting, setSorting] = useState({ column: null, direction: 'asc' });
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const query = useMemo(() => {
    const params = new URLSearchParams({ page: String(page), page_size: '50' });
    Object.entries(filters).forEach(([key, value]) => value && params.set(key, value));
    params.set('sort', sorting.column ? vulnerabilitySortKeys[sorting.column][sorting.direction] : 'newest');
    return params.toString();
  }, [filters, page, sorting]);
  const updateFilters = (update) => {
    setPage(1);
    setLoading(true);
    setFilters(update);
  };
  const updateSorting = (column) => {
    setPage(1);
    setLoading(true);
    setSorting((current) => nextVulnerabilitySort(current, column));
  };
  const resetFilters = () => {
    setSorting({ column: null, direction: 'asc' });
    updateFilters(initial);
  };
  const sortableHeader = (label, column) => {
    const active = sorting.column === column;
    return <th key={column} aria-sort={active ? (sorting.direction === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button type="button" className="sortable-header" onClick={() => updateSorting(column)}>
        {label}
        {active && <small className="sort-indicator" aria-hidden="true">{sorting.direction === 'asc' ? '↑' : '↓'}</small>}
      </button>
    </th>;
  };
  useEffect(() => {
    let active = true;
    setLoading(true);
    Promise.resolve(reload(query)).finally(() => {
      if (active) setLoading(false);
    });
    return () => { active = false; };
  }, [query]);
  useEffect(() => {
    if (!loading && pagination?.page === page && page > Math.max(pagination.page_count, 1)) {
      setPage(1);
    }
  }, [loading, page, pagination?.page, pagination?.page_count]);
  const latest = syncStatus?.runs?.[0];
  return <>
    <header className="page-head">
      <div><p className="eyebrow">EXPOSURE MANAGEMENT</p><h2>Vulnerabilities</h2><p>Prioritize unresolved software exposure.</p></div>
      {canSync && <button className="primary" onClick={() => onSync(query)}>Sync NVD &amp; CISA KEV</button>}
    </header>
    <section className="panel sync-status">
      <div className="panel-head"><div><h3>Vulnerability intelligence status</h3><p>NVD and CISA KEV source synchronization</p></div></div>
      <div className="incident-meta">
        <span>NVD: {syncStatus?.state?.find((item) => item.source_name === 'NVD')?.last_successful_sync_at ? fmt(syncStatus.state.find((item) => item.source_name === 'NVD').last_successful_sync_at) : 'Not synchronized'}</span>
        <span>KEV: {syncStatus?.state?.find((item) => item.source_name === 'CISA_KEV')?.last_successful_sync_at ? fmt(syncStatus.state.find((item) => item.source_name === 'CISA_KEV').last_successful_sync_at) : 'Not synchronized'}</span>
        <span>Latest: {latest ? latest.status + ' - ' + latest.records_imported + ' imported / ' + latest.records_updated + ' updated' : 'No runs'}</span>
      </div>
    </section>
    <FilterPanel
      filters={filters}
      setFilters={updateFilters}
      reset={resetFilters}
      count={loading ? 'Loading...' : pagination?.total ?? 'Count unavailable'}
      label="vulnerabilities"
    >
      <label className="search filter-search"><Search size={17}/><input placeholder="Search CVE, description, or software" value={filters.search} onChange={(e) => updateFilters((current) => ({ ...current, search: e.target.value }))}/></label>
      <FilterField label="Severity"><select value={filters.severity} onChange={(e) => updateFilters((current) => ({ ...current, severity: e.target.value }))}><option value="">All</option>{['NONE','LOW','MEDIUM','HIGH','CRITICAL'].map((value) => <option key={value}>{value}</option>)}</select></FilterField>
      <FilterField label="Status"><select value={filters.status} onChange={(e) => updateFilters((current) => ({ ...current, status: e.target.value }))}><option value="">All</option>{['OPEN','PATCHED','ACCEPTED_RISK','MITIGATED'].map((value) => <option key={value}>{value}</option>)}</select></FilterField>
      <FilterField label="Affected Software"><select value={filters.software_id} onChange={(e) => updateFilters((current) => ({ ...current, software_id: e.target.value }))}><option value="">All</option>{software?.map((item) => <option key={item.software_id} value={item.software_id}>{item.name}</option>)}</select></FilterField>
      <FilterField label="Associated Asset"><select value={filters.asset_id} onChange={(e) => updateFilters((current) => ({ ...current, asset_id: e.target.value }))}><option value="">All</option>{assets?.map((item) => <option key={item.asset_id} value={item.asset_id}>{item.hostname}</option>)}</select></FilterField>
    </FilterPanel>
    <section className="panel table-panel">
      <div className="table-wrap">
        <table>
          <thead><tr>{sortableHeader('CVE ID', 'cve_id')}{sortableHeader('CVSS Score', 'cvss_score')}{sortableHeader('Severity', 'severity')}<th>Status</th><th>KEV</th><th>Affected software</th>{sortableHeader('Published Date', 'published_at')}<th>Description</th></tr></thead>
          <tbody>{!loading && rows?.map((v) => <tr key={v.vuln_id} onClick={() => onSelect(v.vuln_id)}><td className="mono"><strong>{v.cve_id}</strong></td><td>{v.cvss_score ?? '-'}</td><td><span className={severityClass(v.normalized_severity || 'UNRATED')}>{v.normalized_severity || 'Unrated'}</span></td><td><span className="status">{v.status}</span></td><td>{v.is_kev ? <span className="badge critical">KEV</span> : '-'}</td><td>{v.affected_software?.length || v.software_count}</td><td>{v.source_published_at ? fmt(v.source_published_at) : '-'}</td><td className="truncate">{v.description}</td></tr>)}</tbody>
        </table>
        {loading ? <Empty text="Loading vulnerabilities..."/> : !rows?.length && <Empty text="No vulnerabilities found."/>}
      </div>
      <nav className="pagination-controls" aria-label="Vulnerability pages">
        <button type="button" className="text-button" disabled={loading || page <= 1} onClick={() => { setLoading(true); setPage((current) => Math.max(1, current - 1)); }}>Previous</button>
        <span>{loading ? `Loading page ${page}...` : !pagination ? 'Pagination unavailable' : pagination.total === 0 ? 'No results' : `Page ${pagination.page} of ${pagination.page_count}`}</span>
        <button type="button" className="text-button" disabled={loading || !pagination || page >= pagination.page_count} onClick={() => { setLoading(true); setPage((current) => current + 1); }}>Next</button>
      </nav>
    </section>
  </>;
}
function ThreatIntel({ token }) { const [value,setValue]=useState('185.23.45.10'); const [results,setResults]=useState([]); const [error,setError]=useState(''); async function search(e){e.preventDefault();setError('');try{setResults(await request(`/threat-intelligence/${encodeURIComponent(value)}`,token));}catch(err){setResults([]);setError(err.message);}} return <><header className="page-head"><div><p className="eyebrow">MONGODB INTELLIGENCE</p><h2>Threat intelligence</h2><p>Search live semi-structured indicator intelligence.</p></div></header><form className="intel-search" onSubmit={search}><label className="search"><Search size={17}/><input value={value} onChange={(e)=>setValue(e.target.value)} placeholder="IP, domain, URL, hash, or email"/></label><button className="primary">Search</button></form>{error && <Empty text={error}/>}<section className="intel-grid">{results.map((item)=><article className="panel intel-card" key={item.indicator}><span className={item.malicious ? 'badge critical' : 'badge low'}>{item.malicious ? 'MALICIOUS' : 'OBSERVED'}</span><h3 className="mono">{item.indicator}</h3><p>{item.threat_actor} · {item.confidence}% confidence</p><div>{item.tags?.map((tag)=><span className="tag" key={tag}>{tag}</span>)}</div><small>{item.techniques?.join(' · ')}</small></article>)}</section></>; }
function Analytics({ data }) { return <><header className="page-head"><div><p className="eyebrow">ANALYTICS</p><h2>Operational patterns</h2><p>Derived from live PostgreSQL reporting queries.</p></div></header><section className="dashboard-grid"><div className="panel chart-panel"><div className="panel-head"><div><h3>Severity distribution</h3></div></div><ResponsiveContainer width="100%" height={250}><BarChart data={data?.incidents_by_severity}><XAxis dataKey="severity"/><YAxis allowDecimals={false}/><Tooltip/><Bar dataKey="count" fill="#20b5a8" radius={[3,3,0,0]}/></BarChart></ResponsiveContainer></div><div className="panel technique-panel"><div className="panel-head"><div><h3>Most affected assets</h3></div></div>{data?.most_affected_assets?.slice(0,6).map((asset)=><div className="tech-row" key={asset.hostname}><span>{asset.hostname}</span><b>{asset.count}</b></div>)}</div></section></>; }
function Audit({ rows, users, reload }) {
  const initial = { search: '', user_id: '', action: '', entity_name: '', start_date: '', end_date: '', sort: 'newest' };
  const [filters, setFilters] = useState(initial);
  const query = useMemo(() => { const params = new URLSearchParams(); Object.entries(filters).forEach(([key, value]) => value && params.set(key, value)); return params.toString(); }, [filters]);
  const actions = [...new Set((rows || []).map((row) => row.action))].sort();
  const entities = [...new Set((rows || []).map((row) => row.entity_name))].sort();
  useEffect(() => { reload(query); }, [query]);
  return <><header className="page-head"><div><p className="eyebrow">ACCOUNTABILITY</p><h2>Audit logs</h2><p>Authenticated activity from the operational database.</p></div></header><FilterPanel filters={filters} setFilters={setFilters} reset={() => setFilters(initial)} count={rows?.length} label="audit logs"><label className="search filter-search"><Search size={17}/><input placeholder="Search user, action, entity, or details" value={filters.search} onChange={(e) => setFilters((current) => ({ ...current, search: e.target.value }))}/></label><FilterField label="User"><select value={filters.user_id} onChange={(e) => setFilters((current) => ({ ...current, user_id: e.target.value }))}><option value="">All</option>{users?.map((user) => <option key={user.user_id} value={user.user_id}>{user.name}</option>)}</select></FilterField><FilterField label="Action Type"><select value={filters.action} onChange={(e) => setFilters((current) => ({ ...current, action: e.target.value }))}><option value="">All</option>{actions.map((value) => <option key={value}>{value}</option>)}</select></FilterField><FilterField label="Entity / Module"><select value={filters.entity_name} onChange={(e) => setFilters((current) => ({ ...current, entity_name: e.target.value }))}><option value="">All</option>{entities.map((value) => <option key={value}>{value}</option>)}</select></FilterField><FilterField label="Start date"><input type="date" value={filters.start_date} onChange={(e) => setFilters((current) => ({ ...current, start_date: e.target.value }))}/></FilterField><FilterField label="End date"><input type="date" value={filters.end_date} onChange={(e) => setFilters((current) => ({ ...current, end_date: e.target.value }))}/></FilterField><FilterField label="Sort By"><select value={filters.sort} onChange={(e) => setFilters((current) => ({ ...current, sort: e.target.value }))}><option value="newest">Newest First</option><option value="oldest">Oldest First</option><option value="user_asc">User A–Z</option><option value="user_desc">User Z–A</option><option value="action_asc">Action Type A–Z</option><option value="action_desc">Action Type Z–A</option><option value="entity_asc">Entity A–Z</option><option value="entity_desc">Entity Z–A</option></select></FilterField></FilterPanel><section className="panel table-panel"><div className="table-wrap"><table><thead><tr><th>Timestamp</th><th>User</th><th>Action</th><th>Entity</th><th>Details</th></tr></thead><tbody>{rows?.map((row)=><tr key={row.audit_id}><td>{fmt(row.timestamp)}</td><td>{row.user_name || 'System'}</td><td><span className="status">{row.action}</span></td><td>{row.entity_name} #{row.entity_id}</td><td className="truncate">{JSON.stringify(row.details)}</td></tr>)}</tbody></table>{!rows?.length && <Empty text="No audit logs found."/>}</div></section></>;
}

function AppShell({ session, onLogout }) {
  const [active,setActive]=useState('Overview'); const [mobile,setMobile]=useState(false); const [selected,setSelected]=useState(null); const [state,setState]=useState({}); const [error,setError]=useState('');
  const token=session.token; const endpoints={Overview:'/analytics/overview',Incidents:'/incidents',Users:'/users',Assets:'/assets',AssetsOptions:'/assets',Software:'/software',Vulnerabilities:'/vulnerabilities',VulnerabilityStatus:'/vulnerability-intelligence/status','Audit logs':'/audit-logs'};
  async function load(key=active, query=''){ if(!endpoints[key])return; try{const data=await request(`${endpoints[key]}${query ? `?${query}` : ''}`,token);if(key==='Vulnerabilities'&&(!Array.isArray(data?.items)||data.pagination?.page_size!==50||!Number.isInteger(data.pagination?.page)||!Number.isInteger(data.pagination?.total)||!Number.isInteger(data.pagination?.page_count)||data.pagination.page_count!==Math.ceil(data.pagination.total/50)))throw new Error('Vulnerability listing response is missing valid pagination metadata.');setState(s=>({...s,[key]:data}));}catch(err){setError(err.message);} }
  useEffect(()=>{ setError(''); if (active === 'Overview') { load('Overview'); load('Incidents'); } else if (active === 'Incidents') { load('Users'); load('Incidents'); } else if (active === 'Assets') { load('Users'); load('AssetsOptions'); load('Assets'); } else if (active === 'Vulnerabilities') { load('AssetsOptions'); load('Software'); load('VulnerabilityStatus'); } else if (active === 'Audit logs') { load('Users'); load('Audit logs'); } else if (active === 'Report incident') { load('Assets'); } else { load(active); } },[active]);
  function chooseIncident(id){setSelected(id);setActive('Incident detail');setMobile(false);}
  async function chooseVulnerability(id){setSelected(id);setActive('Vulnerability detail');setMobile(false); try { setState((current) => ({ ...current, VulnerabilityDetail: null })); const detail = await request(`/vulnerabilities/${id}`, token); setState((current) => ({ ...current, VulnerabilityDetail: detail })); } catch (err) { setError(err.message); }}
  async function syncVulnerabilities(query){ await request('/vulnerability-intelligence/sync', token, { method: 'POST', body: JSON.stringify({ source: 'ALL' }) }); load('Vulnerabilities', query); load('VulnerabilityStatus'); }
  function reportCreated(id){ setState((current) => ({ ...current, Incidents: undefined })); chooseIncident(id); load('Incidents'); }
  let content=error?<Empty text={error}/>:active==='Overview'?<Overview data={state.Overview} incidents={state.Incidents} chooseIncident={(id)=>id?chooseIncident(id):setActive('Incidents')}/>:active==='Incidents'?<Incidents rows={state.Incidents} users={state.Users} reload={(query)=>load('Incidents', query)} onSelect={chooseIncident} onReport={()=>setActive('Report incident')}/>:active==='Report incident'?<ReportIncident token={token} assets={state.Assets} onCancel={()=>setActive('Incidents')} onCreated={reportCreated}/>:active==='Incident detail'?<Investigation token={token} incidentId={selected||1} onBack={()=>setActive('Incidents')} onOpen={chooseIncident}/>:active==='Vulnerability detail'?<VulnerabilityDetail data={state.VulnerabilityDetail} onBack={()=>setActive('Vulnerabilities')}/>:active==='Assets'?<Assets rows={state.Assets} users={state.Users} options={{ types: [...new Set((state.AssetsOptions || []).map((item) => item.asset_type))].sort(), statuses: [...new Set((state.AssetsOptions || []).map((item) => item.status))].sort() }} reload={(query)=>load('Assets', query)}/>:active==='Vulnerabilities'?<Vulnerabilities rows={state.Vulnerabilities?.items} pagination={state.Vulnerabilities?.pagination} assets={state.AssetsOptions} software={state.Software} syncStatus={state.VulnerabilityStatus} onSelect={chooseVulnerability} onSync={syncVulnerabilities} canSync={session.user.role_name === 'Admin'} reload={(query)=>load('Vulnerabilities', query)}/>:active==='Threat intelligence'?<ThreatIntel token={token}/>:active==='Analytics'?<Analytics data={state.Analytics||state.Overview}/>:<Audit rows={state['Audit logs']} users={state.Users} reload={(query)=>load('Audit logs', query)}/>;
  return <div className="app-shell"><aside className={mobile?'sidebar open':'sidebar'}><div className="brand"><ShieldCheck size={23}/><span>CyberShield</span><button className="mobile-close icon-button" onClick={()=>setMobile(false)}><X size={17}/></button></div><nav>{nav.map(([label,Icon])=><button key={label} onClick={()=>{setActive(label);setMobile(false)}} className={active===label?'active':''}><Icon size={18}/><span>{label}</span></button>)}</nav><div className="account"><div className="avatar">{session.user.name[0]}</div><div><strong>{session.user.name}</strong><span>{session.user.role_name}</span></div><button className="icon-button" title="Sign out" onClick={onLogout}><LogOut size={17}/></button></div></aside><main className="workspace"><header className="topbar"><button className="icon-button mobile-menu" onClick={()=>setMobile(true)}><Menu size={19}/></button><div className="crumb"><span>CyberShield</span><ChevronRight size={14}/><strong>{active}</strong></div><div className="top-actions"><span className="top-time">{new Date().toLocaleDateString([], {weekday:'short',month:'short',day:'numeric'})}</span><button className="icon-button" title="Notifications"><Bell size={18}/></button></div></header><div className="page">{content}</div></main></div>;
}

export default function App(){const [session,setSession]=useState(()=>{try{return JSON.parse(localStorage.getItem('cybershield-session'));}catch{return null;}}); function setLogin(data){localStorage.setItem('cybershield-session',JSON.stringify(data));setSession(data);} function logout(){localStorage.removeItem('cybershield-session');setSession(null);} return session?<AppShell session={session} onLogout={logout}/>:<Login onLogin={setLogin}/>;}
