# CyberShield

CyberShield is a local DBMS prototype for correlating cybersecurity incidents, operational assets, vulnerabilities, indicators, MITRE ATT&CK techniques, and semi-structured threat intelligence.

## Phase 1: database setup

PostgreSQL is the relational system of record. MongoDB holds semi-structured threat intelligence. The scripts use only synthetic data.

1. Copy `.env.example` to `.env`, then set `POSTGRES_PASSWORD` and `MONGODB_URI`.
2. Run `./database/init.ps1`; it creates `cybershield_db` if it does not exist, then builds and verifies PostgreSQL.
4. From `backend`, run `npm install`, `npm run mongo:seed`, then `npm run mongo:verify`.
5. Run `psql $env:DATABASE_URL -v ON_ERROR_STOP=1 -f database/queries.sql` to exercise DBMS demonstration queries.

The relational design contains the original tables plus backward-compatible migrations. `database/` contains schema, migrations, indexes, views, functions/procedure, trigger, seed, verification, and query demonstration scripts. The seeded demo incident is `incident_id = 1`, Phishing Attack Targeting Employee, tied to `LAPTOP-007`, an intentionally vulnerable browser entry, a repeated malicious indicator, the synthetic `Example Group`, and matching MongoDB intelligence.

### Optional additive demo-data top-up

`npm run db:seed-demo` from `backend` is an optional top-up for a disposable local demonstration database. It defaults to a read-only dry run; `npm run db:seed-demo -- --dry-run` is equivalent and prints current counts and planned additions. The dry run connects to PostgreSQL and MongoDB to read counts, but writes nothing.

To apply the synthetic records, set a unique temporary `DEMO_USER_PASSWORD` of at least 16 characters in the local `.env`, then run:

```powershell
Set-Location backend
npm run db:seed-demo -- --apply
```

`--apply` is required to write and is rejected unless both database hosts are `localhost` or loopback addresses. The seeder only adds missing records: PostgreSQL inserts use conflict-safe/no-op checks, MongoDB uses `$setOnInsert`, and existing users and other records are not deleted or overwritten. Rerunning is safe; PostgreSQL and MongoDB do not share a transaction, so rerun after an interrupted cross-database apply. All generated assets, vulnerabilities, incidents, indicators, actors, reports, actions, and audit records are explicitly synthetic.

These are not production credentials or production seed data. New demo users created by this command share the local-only `DEMO_USER_PASSWORD`; the existing SQL seed also contains public demonstration account credentials. Use only a fresh, disposable local database, never reuse these accounts or passwords on a shared or production system, and replace/disable demo accounts before deployment. `DEMO_USER_PASSWORD` is blank in `.env.example` and is never generated or changed by the seeder.

## Phase 2: backend API

The Express API is in `backend/src`. It connects to PostgreSQL and MongoDB with `.env`, uses bcrypt password verification and 8-hour JWTs, and enforces role-based authorization. The baseline SQL dataset includes public synthetic demo accounts; use them only on disposable local databases and replace or disable them before deployment.

Run `npm install` and `npm start` from `backend`. The API listens at `http://localhost:4000`; `GET /health` is unauthenticated. Login with `POST /api/auth/login`, then send the returned token as `Authorization: Bearer <token>`.

Implemented authenticated resources: `GET /api/users`, `GET /api/assets`, `GET /api/assets/:id`, `GET /api/software`, `GET /api/vulnerabilities`, `GET/POST /api/incidents`, `GET/PUT /api/incidents/:id`, `GET /api/incidents/:id/correlation`, `GET/POST /api/incidents/:id/responses`, `POST /api/nlp/analyze`, `POST /api/nlp/classify`, `GET /api/indicators`, `GET /api/threat-intelligence/:indicator`, `GET /api/analytics/overview`, and `GET /api/audit-logs`.

Authenticated users can report incidents with `POST /api/incidents` using a title, category, severity, description, and `detected_at`. Reports may include an affected asset, source, indicators, and investigation notes. New reports are always created as `OPEN` and attributed to the JWT user; only the existing Admin, Security Analyst, and Incident Responder roles can assign incidents or update their lifecycle.

All roles can read operational data. Admins, Security Analysts, and Incident Responders can create/update incidents and record response actions. Audit logs are restricted to Admins and Threat Researchers. The correlation endpoint combines PostgreSQL investigation data with MongoDB matches, evaluates repeated indicators, version-supported critical vulnerability matches, threat-intelligence matches, recurring assets, response gaps, and related incidents, and returns a deterministic relationship graph with evidence-backed paths bounded to four hops. Vulnerability evidence includes software-match type, source evidence, analyst verification, and installed-version assessment; candidates without reliable version support are returned as unverified and do not produce a critical-vulnerability finding.

The relationship graph also correlates MongoDB threat reports with their explicitly referenced indicators, actors, and ATT&CK IDs, and merges exact actor names and ATT&CK IDs with matching PostgreSQL entities. Report and actor relationships retain MongoDB document provenance; malformed optional references are skipped rather than guessed. Vulnerability evidence is scoped to the asset installation that was version-checked; a path through a different asset sharing the same software node is downgraded to `UNVERIFIED`. No relationship is inferred from similar actor names or unsupported associations.

Run `npm run test:integration` and `npm run test:incident-reporting` from `backend` to test endpoints against the live databases, including bcrypt login, RBAC rejection, MongoDB intelligence lookup, incident reporting, write paths, and correlation behavior. Run `npm run test:threat-graph` for database-independent checks of bounded traversal, cycle prevention, path deduplication, mocked MongoDB report/actor expansion, score boundaries, evidence classification, provenance, explanations, and deterministic results.

## NLP incident classification

The separate `nlp_service/` module implements TF-IDF plus Logistic Regression training and a FastAPI inference endpoint for Phishing, Malware, Ransomware, Unauthorized Access, Data Breach, Denial of Service, Social Engineering and Other. Use the reporting form's **Analyze description** action to request an optional suggestion. A suggestion never changes category or severity on its own; the reporter can explicitly apply it and can still edit both fields. Predictions below 55% raw model probability are marked for manual review. Probabilities are not calibrated and are not guarantees of correctness. A preliminary severity suggestion is shown only when explicit high-impact phrases are present, with the matched phrases as its explanation.

**No real-data model exists.** The included 256-row balanced dataset is original synthetic demonstration content, not real incident reports. It can produce a clearly marked local demo model only; its evaluation is not evidence of real-world generalization. The dataset review, public-corpus limitations, and mapping policy remain in [nlp_service/DATASET_REVIEW.md](./nlp_service/DATASET_REVIEW.md).

### Setup and training

From the repository root in PowerShell, create a Python virtual environment and install the isolated service dependencies:

```powershell
Set-Location nlp_service
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
Set-Location ..
```

Prepare a CSV with `text,category` columns and an optional `group_id` identifying the original incident/source record. Create a provenance file from `nlp_service/dataset_provenance.example.json` with the verified source/license, real-data status, human-reviewed labels, reviewed category mappings and a rationale for every mapping. Synthetic or mixed data, unreviewed labels, and mappings that do not cover all eight categories are rejected for production artifact creation.

The trainer removes exact duplicates, groups near-duplicates using character 3–5-gram Jaccard similarity, collapses repeated `group_id` records before splitting, and rejects conflicting labels within duplicate groups. It uses a deterministic stratified 70/15/15 group split. Each category must have enough independent examples to occur in train, validation and test.

First generate and inspect the candidate evaluation report; this step does not create classifier/vectorizer artifacts:

```powershell
python -m nlp_service.train --csv nlp_service/data/incidents.csv --provenance nlp_service/data/provenance.json --output nlp_service/artifacts --test-size 0.15 --validation-size 0.15 --seed 42
```

After reviewing `evaluation.json`, rerun the identical command with `--approve-evaluation` to save model artifacts. Promotion is refused if the CSV, provenance or evaluation differs from the saved candidate report. The evaluation includes per-class precision/recall/F1 and support, macro F1, weighted F1, accuracy, validation/test results, class counts, a fixed-label confusion matrix and split IDs. Test fixtures can exercise this pipeline but are not evidence of real-world model quality. The Logistic Regression probabilities are not calibrated; the 0.55 manual-review threshold remains provisional until validated on real data.

Start the inference service from the repository root:

```powershell
python -m uvicorn nlp_service.app:app --host 127.0.0.1 --port 8001
```

Set `NLP_CLASSIFIER_URL` in the Node backend environment when the Python service is hosted elsewhere. For separate hosts, set the same random `NLP_SERVICE_TOKEN` in both services and bind the Python service only to a private network interface. Keep the unauthenticated development service bound to loopback. `GET /health` reports whether model artifacts are installed; without them `POST /classify` returns 503 and the form remains usable with its manual fields. Authenticated requests flow through `POST /api/nlp/classify`; the legacy rule-based `POST /api/nlp/analyze` remains available for existing MITRE/indicator assistance.

Run `python -m pytest nlp_service/tests` from the repository root and `npm run test:nlp-classifier` from `backend` for database-independent checks. The added Social Engineering category is retained alongside existing categories; existing databases must apply `database/migrations/007_incident_social_engineering_category.sql` once (or rerun `database/init.ps1`). No prediction or severity is persisted automatically.

### College-project demonstration model

The included [synthetic dataset](./nlp_service/demo_data/incidents.csv) contains 32 varied, original synthetic examples per category. It is intentionally not sourced from real incidents. Its provenance labels the examples synthetic, records no external source, and prohibits presenting its evaluation as real-world accuracy. Demo artifact creation is disabled unless both the provenance marks `demonstration_only: true` and the explicit `--allow-synthetic-demo` option is supplied.

From the repository root in PowerShell, activate the NLP environment and generate an evaluation report:

```powershell
.\nlp_service\.venv\Scripts\Activate.ps1
python -m nlp_service.train --csv nlp_service/demo_data/incidents.csv --provenance nlp_service/demo_data/provenance.json --output nlp_service/artifacts --test-size 0.15 --validation-size 0.15 --seed 42 --allow-synthetic-demo
```

Inspect `nlp_service/artifacts/evaluation.json`; it reports metrics only for held-out synthetic examples. Promote the exact same candidate to local demo artifacts:

```powershell
python -m nlp_service.train --csv nlp_service/demo_data/incidents.csv --provenance nlp_service/demo_data/provenance.json --output nlp_service/artifacts --test-size 0.15 --validation-size 0.15 --seed 42 --allow-synthetic-demo --approve-evaluation
```

This writes `vectorizer.joblib`, `classifier.joblib`, `model_metadata.json`, and `evaluation.json`, which are consumed by the FastAPI service. The metadata and evaluation retain the synthetic-only designation. Generated artifacts are ignored by Git and can be recreated with these commands.

To run the complete local application, first configure `.env`, initialize PostgreSQL, and seed MongoDB as described in [Local development](#local-development). The backend checks both databases at startup. Install dependencies once with `python -m pip install -r nlp_service/requirements-dev.txt`, `npm ci` in `backend`, and `npm ci` in `frontend`. Then run these commands in three separate PowerShell terminals from the repository root:

**Terminal 1 — Python classifier**

```powershell
.\nlp_service\.venv\Scripts\Activate.ps1
python -m uvicorn nlp_service.app:app --host 127.0.0.1 --port 8001
```

**Terminal 2 — Express API**

```powershell
Set-Location backend
npm start
```

**Terminal 3 — React frontend**

```powershell
Set-Location frontend
npm run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173`, sign in with the locally seeded demo account documented in [Phase 3: web preview](#phase-3-web-preview), open **Report new incident**, enter a title and description, and select **Analyze description**. The UI displays the model's category, confidence, and extracted keywords. **Use suggested category** is a separate manual action; low-confidence predictions remain flagged for review, and if the Python service is unavailable an error is shown while the editable category/severity fields remain usable.

Run the end-to-end checks from the repository root:

```powershell
python -m pytest nlp_service\tests -q
Set-Location backend
npm run test:nlp-classifier
Set-Location ..\frontend
npm run build
```

## Phase 3: web preview

The React/Vite frontend is in `frontend`. With the backend running on port `4000`, run `npm install` and `npm run dev` from `frontend`, then open `http://127.0.0.1:5173`.

The demo opens on a polished login page and signs into the live analyst dashboard using the local-only analyst account from `database/seed.sql`. Its public demonstration credential is for a fresh, disposable local database only; never use it on a shared or production system. The navigation includes the overview, incident queue, connected investigation, assets, vulnerabilities, MongoDB threat intelligence search, analytics, and audit logs. Select **Phishing Attack Targeting Employee** from the incident queue for the complete professor demo path.

## Phase 4: analyst assistance and graph

The incident investigation now includes a relationship graph driven by the live incident payload: incident to assets, indicators, MITRE techniques, MongoDB threat intelligence, and response actions. It also includes a deterministic NLP assistance panel. The `POST /api/nlp/analyze` endpoint suggests a category, severity, ATT&CK techniques, keywords, and syntactically visible indicators using explainable keyword rules; its results are explicitly advisory and must be confirmed or changed by an analyst.

Each relationship edge includes a deterministic confidence score, classification, human-readable explanation, and provenance (source table or collection, source record ID, and available timestamps). The edge score is the rounded weighted sum `0.30 * source reliability + 0.30 * evidence quality + 0.25 * analyst verification + 0.15 * relationship confidence`, with each factor on a 0-100 scale. Source reliability is 95 for PostgreSQL incident/asset/software/indicator associations, 90 for incident-technique mappings, 85 for PostgreSQL actor-indicator links, 80 for vulnerability software matches, 75 for legacy software-vulnerability links and MongoDB threat actors/reports, 70 for MongoDB threat-indicator intelligence, and 50 for unlisted sources. Evidence quality adds 25 points per non-empty substantive evidence field up to 100; it excludes provenance and relationship metadata, identifiers/titles, match descriptors and outcomes, analyst verification, and confidence values. Missing confidence contributes zero; values from 0 to 1 are treated as fractions and values above 1 as percentages.

An edge is `VERIFIED` only when analyst verification is true, provenance and supporting evidence are present, and no explicit unverified or mismatched installation-version state exists. Software-to-vulnerability edges additionally require `version_match: MATCHED`. Otherwise, an edge is `PROBABLE` only when provenance and evidence exist and its score is at least 40; all other edges are `UNVERIFIED`. For classification, supporting evidence means a non-empty substantive evidence field or non-zero relationship confidence; an explicit unverified match/version state always takes precedence. Path confidence is the lowest constituent edge score (the conservative bottleneck score), and a path is `VERIFIED` only if all edges are verified, `PROBABLE` only if all edges are verified/probable and the path score is at least 40, and `UNVERIFIED` otherwise. This deliberately does not treat absent evidence as confirmation or assume independent edge probabilities.

Graph traversal is capped at four hops, 150 nodes, 300 edges, and 300 paths. Each graph-expansion PostgreSQL or MongoDB query retains at most 100 records (up to 101 are fetched to detect truncation); the graph response reports node, edge, path, and database-row truncation flags. The legacy incident investigation queries remain incident-scoped but are not row-capped, preserving their existing response data. MongoDB actor-name lookups use the seeded name index; report-reference and technique-array lookups may scan their collections because those fields do not have matching indexes.

## Deployment configuration

The target deployment uses Vercel for the frontend, Render for the backend, Neon for PostgreSQL, and MongoDB Atlas for MongoDB.

### Local development

1. Copy `.env.example` to `.env` without overwriting an existing `.env`.
2. For local PostgreSQL, set `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_DB`, `POSTGRES_USER`, and `POSTGRES_PASSWORD`. Leave `DATABASE_URL` empty.
3. Set `MONGODB_URI` and `JWT_SECRET`.
4. Set `FRONTEND_URL=http://localhost:5173` or leave it unset; both `localhost:5173` and `127.0.0.1:5173` are allowed by default.
5. Initialize PostgreSQL with `./database/init.ps1` and seed MongoDB from `backend` with `npm run mongo:seed`.
6. Start the backend from `backend` with `npm start`.
7. Start the frontend from `frontend` with `npm run dev`.

The Vite development proxy sends `/api` requests to `http://localhost:4000`, so no frontend environment variable is required locally.

### Vulnerability intelligence synchronization

Phase 1 integrates the official NVD CVE API 2.0 and CISA KEV JSON catalog. PostgreSQL stores normalized source data in `vulnerability_intelligence`, synchronization state in `vulnerability_sync_state`, run history in `vulnerability_sync_run`, and CPE/software evidence in `vulnerability_software_match`. Existing seeded vulnerability rows and software relationships are retained; matching external CVEs never rewrites seeded descriptions or statuses.

Set `NVD_API_KEY` optionally in the backend environment. It is never exposed to the frontend. The migrations applied by `database/init.ps1` add source-backed NVD descriptions and normalized software correlation indexes. Existing deployments should apply `database/migrations/002_vulnerability_intelligence.sql`, `003_vulnerability_sync_progress.sql`, `004_vulnerability_correlation.sql`, and `006_vulnerability_software_match_lookup.sql` once with `psql`.

Only exact and probable CPE/software matches are persisted; unmatched combinations are not created by new synchronizations. The unapplied `database/migrations/005_cleanup_unmatched_matches.sql` archives and removes legacy unmatched rows only after explicit approval.

All authenticated readers can view synchronization status and imported records. Only Admin users can trigger synchronization:

```text
POST /api/vulnerability-intelligence/sync
{"source":"ALL"}
```

Use `NVD` or `CISA_KEV` for a source-specific refresh. The service uses incremental NVD `lastModStartDate` state, paginates results, retries timeouts/rate limits, refreshes the complete KEV catalog, uses a PostgreSQL advisory lock to prevent overlap, and writes synchronization audit events. A daily scheduler should invoke the protected endpoint from an external job runner; the Render web service does not start a persistent background scheduler.

### Render backend

Create a Render Web Service with:

```text
Root directory: backend
Build command: npm install
Start command: npm start
```

Set these Render environment variables:

```text
DATABASE_URL=your-Neon-connection-string
MONGODB_URI=your-MongoDB-Atlas-connection-string
JWT_SECRET=your-long-random-secret
FRONTEND_URL=https://your-project.vercel.app
NVD_API_KEY=optional-NVD-api-key
```

Render supplies `PORT` automatically. Do not configure `POSTGRES_*` when using `DATABASE_URL`; the backend prefers `DATABASE_URL` for Neon and falls back to the local `POSTGRES_*` variables when it is absent.

### Vercel frontend

Create a Vercel project with:

```text
Root directory: frontend
Build command: npm run build
Output directory: dist
```

Set this Vercel environment variable:

```text
VITE_API_URL=https://your-backend.onrender.com/api
```

`VITE_API_URL` contains only the public API URL. Never put database credentials, `JWT_SECRET`, or `MONGODB_URI` in a `VITE_` variable because Vite exposes those variables to browser code.

The backend accepts the configured Vercel origin plus the two local development origins. Do not set `FRONTEND_URL=*`; wildcard origins are rejected because the API uses credentialed CORS.

## Production security

The production login screen does not prefill demo credentials. Local Vite development keeps the synthetic demo values for the existing demonstration workflow; the seed scripts are manual and are not run by the Render build or start commands.

The backend applies login-only rate limiting, Helmet security headers without an API CSP, request validation for incident and response writes, and a `/ready` endpoint that checks PostgreSQL and MongoDB. Run `npm run test:security` from `backend` against the configured databases to verify these behaviors.
