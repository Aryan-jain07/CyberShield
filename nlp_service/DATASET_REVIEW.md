# CyberShield incident-classification dataset review

**Review date:** 2026-12-02

## Decision

No defensible public training corpus was identified that supplies natural-language
incident descriptions, usable labels for all eight CyberShield categories, and
licensing/provenance suitable for this application. No public or synthetic records
were added to the project, no production model was trained, and no model artifacts
were generated.

Several sources are valuable for narrower tasks or as annotation starting points.
They cannot be combined into an eight-class incident classifier without changing
the meaning of labels, mixing different text domains, or creating unsupported
labels. The candidate counts below were checked against the cited source
descriptions and, where downloadable, the current dataset files. They are source
label counts, not model results.

## Candidate review

| Dataset | Provenance, license and observed labels | Suitability |
|---|---|---|
| [EuRepoC Global Dataset 1.3](https://zenodo.org/records/14965395) | Zenodo describes 3,416 expert-reviewed incidents (2000-2024), consolidated from public reporting, and licenses the dataset CC BY-NC 4.0. Its methodology says incidents are coded by an interdisciplinary team and includes only political/state-linked/politicized incidents and, since 2023, critical-infrastructure incidents. The downloaded global CSV had 3,414 unique incident IDs and non-empty descriptions (two fewer rows than the record-level summary). Its `incident_type` labels overlap: Hijacking with Misuse 1,824; Disruption 1,485; Data theft 1,270; Data theft & Doxing 420; Ransomware 509; Hijacking without Misuse 370; Not available 4. A total of 5,882 label assignments occur across the 3,414 incidents; 1,737 incidents have more than one type. | Best real incident-description candidate, but it does not cover the target taxonomy, is multi-label, and has substantial collection/scope bias. It is non-commercially licensed. “Disruption” is not equivalent to DoS, “Hijacking” is not a precise Unauthorized Access label, and “Data theft” does not cover every Data Breach. Do not collapse these into single labels without incident-level adjudication and license approval. |
| [VERIS Community Database (VCDB)](https://github.com/vz-risk/VCDB) | The repository describes a community-coded database of public incidents and includes multi-sentence natural-language `summary` fields and structured VERIS indicators. Its `LICENSE.txt` says CC BY-SA 4.0; the GitHub API currently reports `NOASSERTION`, and source records refer to third-party reports. The downloaded CSV archive contained 11,719 rows, 11,514 distinct incident IDs and 11,199 non-empty summaries. Counts of positive source indicators were: Phishing 497; Ransomware 1,344; non-ransomware Malware varieties 1,369; DoS varieties 173; non-phishing Social varieties 417; and `data_disclosure.Yes` 8,548. These categories overlap: 2,101 records have more than one of those six candidate indicators. `hacking.result.Infiltrate` occurs on 2,065 rows, but it is an outcome field, not a source label named Unauthorized Access. | Promising for manually selecting incidents and reviewing specific candidate mappings, but not a ready single-label corpus. The unlabelled residual cannot be called Other, and Infiltrate cannot be assumed to mean the target Unauthorized Access category. Resolve duplicate IDs, multi-label cases, source-text rights, CC BY-SA obligations and commercial-use compatibility before reuse. |
| [Multiclass NLP Dataset for Phishing and Social Engineering Threat Detection](https://zenodo.org/records/15235123) | Zenodo reports 624 English email/SMS-like messages and CC BY 4.0. The downloaded workbook has a `Corpus` and a nominal `Labels` column, but the second column is blank in the rows inspected and labels are appended to the text after a tab. Parsed labels: Phishing 114, Malware 78, Scareware 100, Baiting 80, Pretexting 78, NOT-Malicious General Class 171, and 3 rows without a parseable label. | Label quality/data formatting require cleanup; more importantly, message snippets are not incident narratives and the dataset omits most target classes. Phishing→Phishing and Malware→Malware are only message-domain transfers. Baiting and Pretexting are reasonable Social Engineering subtypes. Exclude Scareware (ambiguous between manipulation and malware), NOT-Malicious (not Other), and unlabeled rows. Even after those mappings it cannot train the eight-class incident model. |
| [Microsoft GUIDE](https://www.kaggle.com/datasets/Microsoft/microsoft-security-incident-prediction) | A large real-world SOC corpus with about one million incidents and customer-provided triage grades. The task labels are True Positive, Benign Positive and False Positive; the published schema includes structured incident/evidence features and alert titles, not natural-language incident narratives. Microsoft releases the data under CDLA-Permissive 2.0. | Credible for triage/alert-verdict prediction, not incident-type classification. True Positive is not a synonym for any one of CyberShield's attack categories, and benign/false-positive records are not Other. |
| [WitFoo Precinct6 Cybersecurity Dataset](https://huggingface.co/datasets/witfoo/precinct6-cybersecurity) | The dataset card states Apache 2.0, production-derived sanitized SOC data, incident graphs and attack reports. The report text is deterministically composed from structured incident metadata and the card describes labels as outputs of automated correlation/rules, not independent analyst-adjudicated incident-type labels. | Useful for graph and alert/rule research. Generated reports do not represent independently authored incident narratives; available modus-operandi labels are not a balanced mapping to the eight classes. Do not treat report-derived cues as independent text-classification evidence. |
| [The Ransomware Decade](https://zenodo.org/records/15571866) | A research dataset of 4,070 real ransomware incidents, sourced from public reporting and annotated with text spans/structured attributes. Zenodo license is CC BY-NC-ND 4.0. Its incident CSV is structured and contains no free-text narrative column; full article text is in a separate archive. | One incident type only, so it cannot cover the target classes. Article text and the NoDerivatives/non-commercial license are not a general-purpose training-data grant. Attack-vector labels such as Phishing describe a vector within a ransomware incident; they are not Phishing incident labels. |
| [AnnoCTR](https://github.com/boschresearch/anno-ctr-lrec-coling-2024) | 400 commercial cyber-threat reports; 120 have expert annotations for ATT&CK concepts. The corpus is CC BY-SA 4.0 and the report providers agreed to republication. | Strong candidate for threat-report entity/ATT&CK tasks, but it has no eight-way incident-category labels and CTI reports are not incident reports. |
| [LabelFoundry SOC Threat Descriptions](https://huggingface.co/datasets/TcCreig/labelfoundry-soc-threat-descriptions) | 49 explicitly synthetic descriptions (25 Phishing, 24 Ransomware); access is gated and license is CC BY-NC 4.0. | Not real incident evidence, only two labels, and too small for a useful eight-class benchmark. Keep synthetic examples separate from real data; at most use them for development/UI tests, never as real evaluation data. |
| [Open-MalSec / CyberSec](https://github.com/tegridydev/open-malsec) and other mixed-source collections | Public cards describe mixtures of real and synthetic items or heterogeneous training material, without per-record provenance sufficient to separate sources and validate category meaning. | Do not use a mixed corpus unless each row can be traced to its source, license, real/synthetic status and reviewed label. Broad cybersecurity vocabulary does not establish incident-level labels. |

### Mapping rules and exclusions

The target taxonomy mixes attack mechanisms, incident outcomes and broad
residual classes. A single incident can therefore truthfully match multiple
labels. The existing model is single-label, so mappings must not silently erase
that ambiguity.

| Source label / field | Possible target | Decision |
|---|---|---|
| Zenodo phishing-message `Phishing` | Phishing | Direct label mapping, but exclude from incident training because its text is an email/SMS message, not an incident description. |
| Zenodo message `Malware` | Malware | Direct label name, but exclude from incident training for the same domain mismatch. |
| Zenodo `Baiting`, `Pretexting` | Social Engineering | Semantically defensible as subtypes only when the incident taxonomy explicitly defines Social Engineering to include them. Not enough to cover the class. |
| Zenodo `Scareware` | None | Exclude: the label may describe manipulative messaging or malicious software; the source label does not resolve that distinction. |
| Zenodo `NOT-Malicious General Class`, missing label | None | Exclude. Benign/non-malicious and unknown are not confirmed incidents in the `Other` category. |
| VCDB `action.social.variety.Phishing` | Phishing | Candidate direct mapping. Keep as a reviewable source flag; resolve all other positive indicators on that incident before creating a single-label example. |
| VCDB `action.malware.variety.Ransomware` | Ransomware | Candidate direct mapping, but may co-occur with disclosure, DoS or other malware indicators. |
| VCDB other `action.malware.variety.*` | Malware | Candidate mapping only after excluding ransomware rows and adjudicating overlapping source indicators. |
| VCDB `action.hacking.variety.DoS` / `action.malware.variety.DoS` | Denial of Service | Candidate mapping from explicit DoS varieties; still resolve overlap with other incident outcomes. |
| VCDB `attribute.confidentiality.data_disclosure.Yes` | Data Breach | Candidate mapping from a direct disclosure indicator; review co-occurring attack types and whether the record is a confirmed disclosure. |
| VCDB non-Phishing `action.social.variety.*` | Social Engineering | Not an automatic mapping: VERIS social varieties also include items such as extortion, spam and propaganda. Inspect the specific source variety and incident summary. |
| VCDB `hacking.result.Infiltrate`, EuRepoC `Hijacking*` | Unauthorized Access | Do not map automatically. They describe a result or broader operation type and do not necessarily establish the target category's exact meaning. |
| EuRepoC `Ransomware` | Ransomware | Source type is directly labelled, but political/critical-infrastructure selection bias and CC BY-NC restrictions remain. |
| EuRepoC `Disruption`, `Data theft`, `Hijacking*`, `Not available` | DoS, Data Breach, Unauthorized Access, Other | No automatic mapping. These terms are broader/narrower than the target classes, overlap each other, or represent unavailable information. |
| Any unmatched/unknown/benign row | Other | Never map by absence of another label. `Other` must mean a confirmed cybersecurity incident that is known not to fit the other seven categories. |

No evaluated source gives evidence for mapping all eight classes without
inventing or materially changing labels. In particular, do not infer Other from
benign/false-positive/unknown records, do not infer Data Breach from access
alone, and do not infer Unauthorized Access from a generic attack/hijacking
label.

## Recommended supplementary dataset

Create a small, **real-incident, analyst-curated pilot** from public primary
sources (for example, victim disclosures, regulator notices, CISA advisories,
court records and public breach notifications). Start with roughly 50–100
independent incidents per category (400–800 total) to validate the label guide
and workflow, not to make production-performance claims. A 15% test split would
leave only about 7–15 test cases per class at that size, which is too small for
stable per-class metrics. For a meaningful final test set of 100 independent
cases per class at 15%, plan for approximately 5,400 curated real incidents,
before duplicate filtering.

Each record should include:

- an analyst-authored, concise incident description based on verified facts;
  do not copy copyrighted article prose unless its license permits reuse;
- the canonical incident/source-group ID and source URL(s);
- the exact label, label rationale, evidence locator, source/license review and
  review timestamps;
- two independent analyst labels with adjudication for disagreements;
- explicit `EXCLUDE` handling for unknown, unconfirmed, benign or irreducibly
  multi-label incidents rather than forcing those into Other or a convenient
  class.

Write a short labeling guide before collection. It must define the single
primary category for overlaps (for example, ransomware with confirmed
exfiltration), distinguish phishing from other social engineering, distinguish
unauthorized access from confirmed data disclosure, and define Other as a
confirmed incident outside the other seven classes. If analysts cannot agree
on a single primary label, exclude the record until the product supports
multi-label output.

Synthetic examples belong in a separate, explicitly labeled demo dataset.
The trainer blocks them by default and permits local demonstration artifacts
only when provenance sets `source_type` to `synthetic` and
`demonstration_only` to true, and the operator explicitly supplies
`--allow-synthetic-demo`. Metrics from their held-out split describe only
synthetic text; they are not evidence of model performance on real incidents.
Mixed-source data remain rejected.

## Training/evaluation safeguards

The trainer now:

1. requires a real dataset, human-reviewed labels and reviewed, documented
   mappings covering all eight target categories;
2. removes exact duplicates, clusters near-duplicates using character 3–5-gram
   Jaccard similarity at 0.85, and collapses records sharing an optional
   `group_id` before splitting; conflicting labels in a duplicate/source group
   are rejected;
3. makes deterministic, stratified, incident-group-level 70/15/15
   train/validation/test splits and requires every class in each split;
4. reports validation and test precision/recall/F1 per class, macro F1,
   weighted F1, accuracy, class support and a fixed-label confusion matrix.
   The test split is not used to fit the vectorizer or classifier;
5. writes an evaluation report first and does not create model artifacts until
   the same CSV, provenance and deterministic report are explicitly approved
   in a second run.

The Logistic Regression `predict_proba` output remains an uncalibrated model
score. No probability calibration has been performed or claimed. The 0.55
manual-review threshold is a provisional UI policy and must be revisited against
real validation data, including per-class confidence/coverage and error review.

## Remaining data requirements

Before a production model can be trained:

1. obtain a redistribution/training license appropriate for CyberShield's use,
   and confirm the rights for any included source narratives;
2. supply enough real incident narratives for all eight categories, with row-
   level provenance and labels that match a reviewed mapping;
3. agree on a single-label overlap policy or change the product/API to support
   multi-label predictions;
4. curate and adjudicate independent incident groups, then inspect the
   generated train/validation/test report before artifact promotion;
5. evaluate low-confidence behavior and probability calibration separately.

Until then, no real-data precision, recall, F1, confusion matrix, model
confidence quality or production inference claim is available.

## College-project synthetic demonstration

The separate `demo_data/incidents.csv` contains 256 original synthetic
descriptions, balanced at 32 rows per model category. Its accompanying
`provenance.json` explicitly records that there is no external source, the
examples are not factual incident records, and they have not been independently
human-reviewed. It is suitable only for running the local demonstration.

The trainer blocks synthetic sources by default. Local artifact generation
requires both the provenance's `demonstration_only: true` marker and the
operator's `--allow-synthetic-demo` flag. Even though the pipeline emits a
held-out evaluation report, those scores reflect only the synthetic examples
and must not be reported as real-world accuracy or generalization.
