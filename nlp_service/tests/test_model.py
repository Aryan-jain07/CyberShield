import csv
import json
from pathlib import Path

import pytest

from nlp_service.model import (
    CATEGORIES,
    _save_artifacts,
    load_artifacts,
    predict_incident,
    train_and_evaluate,
    train_from_files,
)


FIXTURE_TEXTS = {
    "Phishing": [
        "Employee received a deceptive email asking for credentials at a fake sign-in portal.",
        "A payroll impersonation message linked staff to a fraudulent password collection page.",
        "A fake shipping notification SMS redirected a user to a spoofed account login.",
        "The employee followed a spearphishing link and entered the work password on a cloned SSO site.",
        "A forged vendor invoice email requested sign-in details through a counterfeit web form.",
        "A QR code on a conference poster opened a credential-harvesting page posing as corporate access.",
        "A fake tax refund notice lured mobile users into submitting bank login information.",
        "A malicious attachment arrived in a targeted email pretending to be from human resources.",
    ],
    "Malware": [
        "Endpoint quarantined a malicious executable that installed a credential-stealing trojan.",
        "An infected workstation launched a worm that spread through shared folders.",
        "Malware altered system settings and disabled endpoint protection.",
        "A downloaded payload installed spyware on a user's laptop.",
        "Antivirus detected a remote access trojan communicating with a control server.",
        "A malicious script ran on the server and modified local files.",
        "A trojanized installer dropped malware onto several employee endpoints.",
        "Forensic analysis confirmed malware persistence through a scheduled task.",
    ],
    "Ransomware": [
        "Ransomware encrypted files and displayed a ransom note.",
        "A backup server was locked by ransomware and a payment deadline appeared.",
        "Extortion malware renamed documents then demanded cryptocurrency for decryption.",
        "Operations halted after ransomware encrypted shared drives across workstations.",
        "A double extortion group threatened to publish stolen files unless paid.",
        "A malicious locker disabled database access and left ransom instructions.",
        "Ransomware encrypted endpoint records and disrupted the recovery process.",
        "Files became unreadable after a ransomware payload executed and attackers demanded payment.",
    ],
    "Unauthorized Access": [
        "An unknown user logged into the admin console using another employee's stolen account.",
        "An intruder gained access to a company server without authorization through a misconfigured account.",
        "An unauthorized sign-in bypassed MFA and exposed an internal management dashboard.",
        "An attacker used stolen credentials to enter the corporate VPN and access files.",
        "A former employee account was used to reach restricted systems after termination.",
        "A remote actor escalated privileges and opened internal databases without approval.",
        "An unapproved login from an external network accessed sensitive systems.",
        "A compromised service account enabled an intruder to reach an internal host.",
    ],
    "Data Breach": [
        "Personal records were exposed online after cloud storage was misconfigured.",
        "A customer database was stolen and disclosed by attackers.",
        "Employee PII leaked publicly in a third-party security incident.",
        "Confidential documents were accessed and copied from a company server.",
        "A public bucket exposed medical records to unauthorized viewers.",
        "A breach notice confirmed unauthorized disclosure of client financial records.",
        "A threat actor exfiltrated data and published it on a leak site.",
        "Backup files containing sensitive information were sent to an unintended recipient.",
    ],
    "Denial of Service": [
        "A flood of connection requests made the public web portal unavailable.",
        "Distributed denial of service overwhelmed network bandwidth and halted service.",
        "Botnet traffic disrupted online banking for several hours.",
        "An external request storm prevented customers from reaching the API endpoint.",
        "Volumetric DDoS made the company's web services inaccessible.",
        "An attacker exhausted server resources and caused a sustained outage.",
        "A traffic flood overwhelmed DNS resolution and interrupted customer access.",
        "Malicious requests saturated application servers and blocked legitimate activity.",
    ],
    "Social Engineering": [
        "A caller impersonated the IT help desk to obtain an employee's one-time code.",
        "A fraudster posed as the chief executive and pressured finance staff to transfer funds.",
        "An attacker manipulated an employee over the phone into resetting a colleague's password.",
        "A pretexting caller convinced service desk staff to reveal internal account information.",
        "A fake support agent used a fabricated story to obtain remote access.",
        "An adversary gained trust through in-person deception and obtained a visitor badge.",
        "A scam message pressured staff to bypass verification and share confidential details.",
        "A manipulator posed as a trusted supplier to learn the finance team's payment process.",
    ],
    "Other": [
        "A vulnerability scan generated an unexpected security alert, but no intrusion was confirmed.",
        "A policy monitor reported unusual configuration changes without establishing an attack.",
        "Endpoint protection blocked a suspicious file before it executed.",
        "The security team investigated network behavior that did not match a known attack type.",
        "An audit detected an outdated operating system requiring remediation.",
        "Routine system activity triggered a false positive with no malicious action observed.",
        "Cloud configuration drift produced a compliance alert without evidence of intrusion.",
        "Monitoring identified an anomalous process under investigation, but no impact was found.",
    ],
}


def fixture_rows() -> list[dict[str, str]]:
    return [
        {"text": text, "category": category}
        for category in CATEGORIES
        for text in FIXTURE_TEXTS[category]
    ]


def verified_test_provenance() -> dict[str, object]:
    return {
        "dataset_name": "isolated model-pipeline test fixture",
        "source_url": "https://dataset.test/source",
        "license": "test-only",
        "source_type": "real",
        "labeling_method": "isolated unit-test fixture with explicit test labels",
        "human_reviewed": True,
        "category_mappings_reviewed": True,
        "label_mappings": [
            {
                "source_label": category,
                "target_category": category,
                "rationale": "Unit test exercises the reviewed mapping requirement.",
            }
            for category in CATEGORIES
        ],
    }


def synthetic_demo_provenance() -> dict[str, object]:
    return {
        **verified_test_provenance(),
        "dataset_name": "isolated synthetic demonstration fixture",
        "source_url": "Original synthetic examples; no external source.",
        "license": "Original project-authored demonstration content.",
        "source_type": "synthetic",
        "demonstration_only": True,
        "human_reviewed": False,
    }


def write_training_files(
    directory: Path,
    rows: list[dict[str, str]],
) -> tuple[Path, Path]:
    csv_path = directory / "training.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=["text", "category", "group_id"])
        writer.writeheader()
        writer.writerows(rows)
    provenance_path = directory / "provenance.json"
    provenance_path.write_text(
        json.dumps(verified_test_provenance()),
        encoding="utf-8",
    )
    return csv_path, provenance_path


def test_training_evaluates_stratified_grouped_three_way_split():
    trained = train_and_evaluate(fixture_rows(), random_state=17)
    evaluation = trained["evaluation"]
    split = evaluation["split"]
    assert split["method"] == "stratified 70/15/15 group split after near-duplicate clustering"
    assert split["random_state"] == 17
    assert set(split["class_counts"]) == {"train", "validation", "test"}
    assert all(
        set(split["class_counts"][name]) == set(CATEGORIES)
        for name in ("train", "validation", "test")
    )
    group_ids = split["group_ids"]
    assert not set(group_ids["train"]) & set(group_ids["validation"])
    assert not set(group_ids["train"]) & set(group_ids["test"])
    assert not set(group_ids["validation"]) & set(group_ids["test"])

    assert len(evaluation["confusion_matrix"]) == len(CATEGORIES)
    assert all(len(row) == len(CATEGORIES) for row in evaluation["confusion_matrix"])
    for metric in ("accuracy", "macro_precision", "macro_recall", "macro_f1", "weighted_f1"):
        assert 0.0 <= evaluation[metric] <= 1.0
    for category in CATEGORIES:
        assert set(evaluation["per_class"][category]) == {
            "precision",
            "recall",
            "f1",
            "support",
        }
        assert evaluation["per_class"][category]["support"] > 0
    assert set(trained["classifier"].classes_) == set(CATEGORIES)


def test_training_rejects_missing_classes_and_conflicting_duplicates():
    with pytest.raises(ValueError, match="every category"):
        train_and_evaluate(fixture_rows()[:-8])

    rows = fixture_rows()
    rows.append({"text": rows[0]["text"].upper(), "category": "Malware"})
    with pytest.raises(ValueError, match="conflicting categories"):
        train_and_evaluate(rows)


def test_near_duplicates_and_source_groups_are_collapsed_before_splitting():
    rows = fixture_rows()
    rows[0]["group_id"] = "phishing-case-1"
    rows[1]["group_id"] = "phishing-case-1"
    rows.append({
        "text": rows[0]["text"].replace("Employee", "Employes"),
        "category": "Phishing",
    })

    trained = train_and_evaluate(rows, random_state=3)
    assert trained["evaluation"]["near_duplicate_or_source_group_rows_removed"] >= 2
    assert sum(trained["evaluation"]["split"]["group_counts"].values()) == trained["row_count"]


def test_near_duplicate_with_conflicting_category_is_rejected():
    rows = fixture_rows()
    rows.append({
        "text": rows[0]["text"].replace("Employee", "Employes"),
        "category": "Malware",
    })
    with pytest.raises(ValueError, match="Near-duplicate.*conflicting categories"):
        train_and_evaluate(rows)


def test_training_requires_source_and_rejects_synthetic_data(tmp_path: Path):
    csv_path, _ = write_training_files(tmp_path, fixture_rows())
    provenance_path = tmp_path / "synthetic-provenance.json"
    provenance_path.write_text(json.dumps({
        **verified_test_provenance(),
        "source_type": "synthetic",
    }), encoding="utf-8")
    with pytest.raises(ValueError, match="Synthetic datasets are blocked"):
        train_from_files(csv_path, provenance_path, tmp_path / "artifacts")


def test_synthetic_artifacts_require_explicit_demo_opt_in(tmp_path: Path):
    csv_path, provenance_path = write_training_files(tmp_path, fixture_rows())
    provenance_path.write_text(
        json.dumps(synthetic_demo_provenance()),
        encoding="utf-8",
    )
    artifact_directory = tmp_path / "demo-artifacts"

    with pytest.raises(ValueError, match="explicit demo opt-in"):
        train_from_files(csv_path, provenance_path, artifact_directory)

    candidate = train_from_files(
        csv_path,
        provenance_path,
        artifact_directory,
        allow_synthetic_demo=True,
    )
    assert candidate["artifacts_saved"] is False
    assert candidate["dataset"]["source_type"] == "synthetic"

    promoted = train_from_files(
        csv_path,
        provenance_path,
        artifact_directory,
        approve_evaluation=True,
        allow_synthetic_demo=True,
    )
    assert promoted["artifacts_saved"] is True
    assert promoted["demonstration_only"] is True
    assert promoted["dataset"]["demonstration_only"] is True
    assert promoted["training_rows"] == (
        candidate["evaluation"]["split"]["group_counts"]["train"]
    )
    assert promoted["dataset_rows"] == len(fixture_rows())
    assert (artifact_directory / "classifier.joblib").is_file()
    assert (artifact_directory / "vectorizer.joblib").is_file()

    mixed_provenance = {**synthetic_demo_provenance(), "source_type": "mixed"}
    provenance_path.write_text(json.dumps(mixed_provenance), encoding="utf-8")
    with pytest.raises(ValueError, match="Mixed or unsupported"):
        train_from_files(
            csv_path,
            provenance_path,
            artifact_directory,
            allow_synthetic_demo=True,
        )


def test_model_artifacts_require_review_of_an_unchanged_evaluation(tmp_path: Path):
    csv_path, provenance_path = write_training_files(tmp_path, fixture_rows())
    artifact_directory = tmp_path / "artifacts"

    candidate = train_from_files(csv_path, provenance_path, artifact_directory)
    assert candidate["artifacts_saved"] is False
    assert (artifact_directory / "evaluation.json").is_file()
    assert not (artifact_directory / "classifier.joblib").exists()

    promoted = train_from_files(
        csv_path,
        provenance_path,
        artifact_directory,
        approve_evaluation=True,
    )
    assert promoted["artifacts_saved"] is True
    assert (artifact_directory / "classifier.joblib").is_file()
    assert (artifact_directory / "vectorizer.joblib").is_file()

    csv_path.write_text(
        csv_path.read_text(encoding="utf-8").replace(
            "Employee received",
            "Staff member received",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="dataset, provenance, or evaluation changed"):
        train_from_files(
            csv_path,
            provenance_path,
            artifact_directory,
            approve_evaluation=True,
        )


def test_model_and_vectorizer_are_saved_and_loaded(tmp_path: Path):
    trained = train_and_evaluate(fixture_rows())
    metadata = {
        "categories": list(CATEGORIES),
        "dataset": {"source_type": "synthetic", "labeling_method": "test fixture only"},
        "evaluation": trained["evaluation"],
    }
    _save_artifacts(tmp_path, trained, metadata)

    assert (tmp_path / "vectorizer.joblib").is_file()
    assert (tmp_path / "classifier.joblib").is_file()
    assert (tmp_path / "evaluation.json").is_file()
    assert (tmp_path / "model_metadata.json").is_file()
    loaded = load_artifacts(tmp_path)
    prediction = predict_incident(
        "Suspicious message",
        "employee received a deceptive email asking for credentials",
        loaded,
    )
    assert prediction["predicted_category"] == "Phishing"
    assert loaded["metadata"]["dataset"]["source_type"] == "synthetic"


def test_model_prediction_returns_keywords_and_explainable_severity():
    trained = train_and_evaluate(fixture_rows())
    prediction = predict_incident(
        "Ransomware event",
        "Ransomware encrypted files and displayed a ransom note.",
        trained,
    )
    assert prediction["predicted_category"] == "Ransomware"
    assert 0.0 <= prediction["confidence"] <= 1.0
    assert isinstance(prediction["manual_review_required"], bool)
    assert prediction["extracted_keywords"]
    assert prediction["suggested_severity"] == "CRITICAL"
    assert prediction["severity_evidence"]
    assert "Preliminary CRITICAL" in prediction["severity_explanation"]


def test_severity_is_not_inferred_without_impact_phrases():
    trained = train_and_evaluate(fixture_rows())
    prediction = predict_incident(
        "Unusual event",
        "Analyst observed a new process that requires investigation.",
        trained,
    )
    assert prediction["suggested_severity"] is None
    assert prediction["severity_evidence"] == []


def test_negated_impact_phrase_does_not_trigger_severity_suggestion():
    trained = train_and_evaluate(fixture_rows())
    prediction = predict_incident(
        "Investigation",
        "No evidence of ransomware; the alert was not confirmed.",
        trained,
    )
    assert prediction["suggested_severity"] is None
    assert prediction["severity_evidence"] == []
