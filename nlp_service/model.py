import csv
import hashlib
import json
import math
import os
import re
import unicodedata
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import sklearn
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split


CATEGORIES = (
    "Phishing",
    "Malware",
    "Ransomware",
    "Unauthorized Access",
    "Data Breach",
    "Denial of Service",
    "Social Engineering",
    "Other",
)
LOW_CONFIDENCE_THRESHOLD = 0.55
DEFAULT_MODEL_DIRECTORY = Path(__file__).parent / "artifacts"
NEAR_DUPLICATE_JACCARD_THRESHOLD = 0.85
DEFAULT_TEST_SIZE = 0.15
DEFAULT_VALIDATION_SIZE = 0.15

_HTML_TAG = re.compile(r"<[^>]*>")
_WHITESPACE = re.compile(r"\s+")
_SEVERITY_MARKERS = (
    (
        "CRITICAL",
        (
            "ransomware",
            "ransom note",
            "files encrypted",
            "data exfiltration",
            "confirmed data theft",
            "widespread outage",
        ),
    ),
    (
        "HIGH",
        (
            "data breach",
            "unauthorized access",
            "unauthorised access",
            "account compromised",
            "credential theft",
            "exfiltration",
            "denial of service",
            "service unavailable",
        ),
    ),
)


def preprocess_text(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value)
    without_tags = _HTML_TAG.sub(" ", normalized)
    return _WHITESPACE.sub(" ", without_tags).strip().lower()


def _validate_dataset_rows(
    rows: list[dict[str, str]],
) -> tuple[list[str], list[str], list[str], int, int]:
    unique_rows: dict[str, int] = {}
    texts: list[str] = []
    labels: list[str] = []
    source_groups: list[set[str]] = []
    duplicate_count = 0
    for row_number, row in enumerate(rows, start=2):
        text = row.get("text", "")
        category = row.get("category", "")
        if not isinstance(text, str) or not preprocess_text(text):
            raise ValueError(f"Dataset row {row_number} has empty text.")
        if category not in CATEGORIES:
            raise ValueError(
                f"Dataset row {row_number} has unsupported category {category!r}; "
                "labels must exactly match the documented category list."
            )
        normalized = preprocess_text(text)
        previous = unique_rows.get(normalized)
        if previous is not None:
            if previous != category:
                raise ValueError(
                    f"Duplicate normalized text has conflicting categories at row {row_number}."
                )
            duplicate_count += 1
            group_id = (row.get("group_id") or "").strip()
            if group_id:
                source_groups[previous].add(group_id)
            continue
        unique_rows[normalized] = len(texts)
        texts.append(normalized)
        labels.append(category)
        group_id = (row.get("group_id") or "").strip()
        source_groups.append({group_id} if group_id else set())

    counts = Counter(labels)
    missing = [category for category in CATEGORIES if counts[category] < 2]
    if missing:
        raise ValueError(
            "Training requires at least two unique labeled examples for every category; "
            f"missing or underrepresented: {', '.join(missing)}."
        )
    texts, labels, group_ids, grouped_duplicates = _group_duplicate_rows(
        texts,
        labels,
        source_groups,
    )
    return texts, labels, group_ids, duplicate_count, grouped_duplicates


def _group_duplicate_rows(
    texts: list[str],
    labels: list[str],
    source_groups: list[set[str]],
) -> tuple[list[str], list[str], list[str], int]:
    parents = list(range(len(texts)))

    def find(index: int) -> int:
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    def union(first: int, second: int) -> None:
        first_root = find(first)
        second_root = find(second)
        if first_root != second_root:
            parents[max(first_root, second_root)] = min(first_root, second_root)

    first_by_source_group: dict[str, int] = {}
    for index, group_ids in enumerate(source_groups):
        for group_id in group_ids:
            previous = first_by_source_group.setdefault(group_id, index)
            union(index, previous)

    try:
        vectors = CountVectorizer(
            analyzer="char",
            binary=True,
            lowercase=False,
            ngram_range=(3, 5),
        ).fit_transform(texts)
    except ValueError as error:
        if "empty vocabulary" not in str(error).lower():
            raise
    else:
        row_sizes = vectors.getnnz(axis=1)
        shared_shingles = (vectors @ vectors.T).tocoo()
        for first, second, intersection in zip(
            shared_shingles.row,
            shared_shingles.col,
            shared_shingles.data,
        ):
            if first >= second:
                continue
            union_size = row_sizes[first] + row_sizes[second] - intersection
            if intersection / union_size >= NEAR_DUPLICATE_JACCARD_THRESHOLD:
                union(first, second)

    rows_by_root: dict[int, list[int]] = {}
    for index in range(len(texts)):
        rows_by_root.setdefault(find(index), []).append(index)

    kept_texts: list[str] = []
    kept_labels: list[str] = []
    group_ids: list[str] = []
    for root, indices in sorted(rows_by_root.items()):
        categories = {labels[index] for index in indices}
        if len(categories) > 1:
            raise ValueError(
                "Near-duplicate or source-grouped rows have conflicting categories."
            )
        kept_texts.append(texts[root])
        kept_labels.append(labels[root])
        group_ids.append(f"group-{root}")
    return kept_texts, kept_labels, group_ids, len(texts) - len(kept_texts)


def _split_group_indices(
    labels: list[str],
    group_ids: list[str],
    test_size: float,
    validation_size: float,
    random_state: int,
) -> tuple[list[int], list[int], list[int]]:
    if (
        not math.isfinite(test_size)
        or not math.isfinite(validation_size)
        or test_size <= 0
        or validation_size <= 0
        or test_size + validation_size >= 1
    ):
        raise ValueError(
            "test_size and validation_size must be greater than zero and sum to less than one."
        )

    row_by_group = {group_id: index for index, group_id in enumerate(group_ids)}
    label_by_group = {
        group_id: labels[index]
        for index, group_id in enumerate(group_ids)
    }
    group_labels = [label_by_group[group_id] for group_id in group_ids]
    group_counts = Counter(group_labels)
    underrepresented = [
        category for category in CATEGORIES if group_counts[category] < 3
    ]
    if underrepresented:
        raise ValueError(
            "Stratified train/validation/test evaluation requires at least three "
            "independent incident groups per category after deduplication; "
            f"underrepresented: {', '.join(underrepresented)}."
        )

    test_count = math.ceil(len(group_ids) * test_size)
    train_validation_groups = len(group_ids) - test_count
    validation_count = math.ceil(
        train_validation_groups * validation_size / (1 - test_size)
    )
    if test_count < len(CATEGORIES) or validation_count < len(CATEGORIES):
        raise ValueError(
            "The stratified test and validation splits must each contain at least "
            "one independent group for every category."
        )

    train_validation, test = train_test_split(
        group_ids,
        test_size=test_size,
        random_state=random_state,
        stratify=group_labels,
    )
    train_validation_labels = [label_by_group[group_id] for group_id in train_validation]
    train, validation = train_test_split(
        train_validation,
        test_size=validation_size / (1 - test_size),
        random_state=random_state,
        stratify=train_validation_labels,
    )

    train_groups = set(train)
    validation_groups = set(validation)
    test_groups = set(test)
    if (
        train_groups & validation_groups
        or train_groups & test_groups
        or validation_groups & test_groups
    ):
        raise RuntimeError("Incident groups leaked between the data splits.")

    return (
        sorted(row_by_group[group_id] for group_id in train_groups),
        sorted(row_by_group[group_id] for group_id in validation_groups),
        sorted(row_by_group[group_id] for group_id in test_groups),
    )


def _evaluate_predictions(
    expected: list[str],
    predicted: list[str],
) -> dict[str, Any]:
    report = classification_report(
        expected,
        predicted,
        labels=CATEGORIES,
        target_names=CATEGORIES,
        output_dict=True,
        zero_division=0,
    )
    return {
        "accuracy": float(accuracy_score(expected, predicted)),
        "macro_precision": float(report["macro avg"]["precision"]),
        "macro_recall": float(report["macro avg"]["recall"]),
        "macro_f1": float(report["macro avg"]["f1-score"]),
        "weighted_f1": float(report["weighted avg"]["f1-score"]),
        "per_class": {
            category: {
                "precision": float(report[category]["precision"]),
                "recall": float(report[category]["recall"]),
                "f1": float(report[category]["f1-score"]),
                "support": int(report[category]["support"]),
            }
            for category in CATEGORIES
        },
        "confusion_matrix": confusion_matrix(
            expected,
            predicted,
            labels=CATEGORIES,
        ).tolist(),
    }


def train_and_evaluate(
    rows: list[dict[str, str]],
    test_size: float = DEFAULT_TEST_SIZE,
    random_state: int = 42,
    validation_size: float = DEFAULT_VALIDATION_SIZE,
) -> dict[str, Any]:
    texts, labels, group_ids, exact_duplicate_count, near_duplicate_count = (
        _validate_dataset_rows(rows)
    )
    train_indices, validation_indices, test_indices = _split_group_indices(
        labels,
        group_ids,
        test_size=test_size,
        validation_size=validation_size,
        random_state=random_state,
    )
    train_texts = [texts[index] for index in train_indices]
    train_labels = [labels[index] for index in train_indices]
    validation_texts = [texts[index] for index in validation_indices]
    validation_labels = [labels[index] for index in validation_indices]
    test_texts = [texts[index] for index in test_indices]
    test_labels = [labels[index] for index in test_indices]

    vectorizer = TfidfVectorizer(
        lowercase=False,
        ngram_range=(1, 2),
        max_features=50_000,
        sublinear_tf=True,
        strip_accents="unicode",
    )
    train_vectors = vectorizer.fit_transform(train_texts)
    classifier = LogisticRegression(
        class_weight="balanced",
        max_iter=1_000,
        random_state=random_state,
    )
    classifier.fit(train_vectors, train_labels)

    validation_predictions = classifier.predict(
        vectorizer.transform(validation_texts)
    ).tolist()
    test_predictions = classifier.predict(vectorizer.transform(test_texts)).tolist()
    validation_results = _evaluate_predictions(
        validation_labels,
        validation_predictions,
    )
    test_results = _evaluate_predictions(
        test_labels,
        test_predictions,
    )
    split_class_counts = {
        "train": dict(sorted(Counter(train_labels).items())),
        "validation": dict(sorted(Counter(validation_labels).items())),
        "test": dict(sorted(Counter(test_labels).items())),
    }
    evaluation = {
        "categories": list(CATEGORIES),
        **test_results,
        "validation": validation_results,
        "test": test_results,
        "classification_report": classification_report(
            test_labels,
            test_predictions,
            labels=CATEGORIES,
            target_names=CATEGORIES,
            output_dict=True,
            zero_division=0,
        ),
        "split": {
            "method": "stratified 70/15/15 group split after near-duplicate clustering",
            "test_size": test_size,
            "validation_size": validation_size,
            "random_state": random_state,
            "group_counts": {
                "train": len(train_indices),
                "validation": len(validation_indices),
                "test": len(test_indices),
            },
            "group_ids": {
                "train": [group_ids[index] for index in train_indices],
                "validation": [group_ids[index] for index in validation_indices],
                "test": [group_ids[index] for index in test_indices],
            },
            "class_counts": split_class_counts,
        },
        "duplicate_rows_removed": exact_duplicate_count + near_duplicate_count,
        "near_duplicate_or_source_group_rows_removed": near_duplicate_count,
    }
    return {
        "classifier": classifier,
        "vectorizer": vectorizer,
        "evaluation": evaluation,
        "class_counts": dict(sorted(Counter(labels).items())),
        "row_count": len(texts),
        "group_ids": group_ids,
    }


def _validate_provenance(
    provenance_path: Path,
    allow_synthetic_demo: bool = False,
) -> dict[str, Any]:
    try:
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read dataset provenance file: {error}") from error
    required = ("dataset_name", "source_url", "license", "source_type", "labeling_method")
    missing = [key for key in required if not isinstance(provenance.get(key), str)
               or not provenance[key].strip()]
    if missing:
        raise ValueError(f"Dataset provenance is missing: {', '.join(missing)}.")
    if (
        provenance["source_type"] == "real"
        and not provenance["source_url"].startswith("https://")
    ):
        raise ValueError("Dataset source_url must be an HTTPS source.")
    if "example.invalid" in provenance["source_url"] or "replace" in provenance["source_url"].lower():
        raise ValueError("Replace the example dataset URL with its verified source.")
    if "replace" in provenance["license"].lower():
        raise ValueError("Replace the example license with the verified dataset license.")
    if provenance["source_type"] == "synthetic":
        if not allow_synthetic_demo or provenance.get("demonstration_only") is not True:
            raise ValueError(
                "Synthetic datasets are blocked by default. Demo artifacts require "
                "demonstration_only=true and the explicit demo opt-in."
            )
    elif provenance["source_type"] != "real":
        raise ValueError(
            "Mixed or unsupported source types cannot be used to create model artifacts."
        )
    if (
        provenance["source_type"] == "real"
        and provenance.get("human_reviewed") is not True
    ):
        raise ValueError("Production artifacts require human-reviewed incident labels.")
    if provenance["source_type"] == "synthetic" and provenance.get("human_reviewed") is not False:
        raise ValueError(
            "Synthetic demo provenance must not claim human review of real incident labels."
        )
    if provenance.get("category_mappings_reviewed") is not True:
        raise ValueError("Production artifacts require reviewed source-to-category mappings.")
    mappings = provenance.get("label_mappings")
    if not isinstance(mappings, list) or not mappings:
        raise ValueError("Dataset provenance must document every source-label mapping.")
    mapped_categories: set[str] = set()
    for mapping in mappings:
        if not isinstance(mapping, dict):
            raise ValueError("Each label mapping must be a JSON object.")
        source_label = mapping.get("source_label")
        target_category = mapping.get("target_category")
        rationale = mapping.get("rationale")
        if not all(
            isinstance(value, str) and value.strip()
            for value in (source_label, target_category, rationale)
        ):
            raise ValueError(
                "Each label mapping requires a source_label, target_category, and rationale."
            )
        if target_category not in (*CATEGORIES, "EXCLUDE"):
            raise ValueError(
                f"Label mapping has unsupported target category {target_category!r}."
            )
        if target_category != "EXCLUDE":
            mapped_categories.add(target_category)
    if mapped_categories != set(CATEGORIES):
        missing_categories = sorted(set(CATEGORIES) - mapped_categories)
        raise ValueError(
            "Reviewed label mappings must cover all eight model categories; "
            f"missing: {', '.join(missing_categories)}."
        )
    return provenance


def _read_csv(csv_path: Path) -> list[dict[str, str]]:
    try:
        with csv_path.open("r", encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            if not reader.fieldnames or not {"text", "category"}.issubset(reader.fieldnames):
                raise ValueError("Dataset CSV must include 'text' and 'category' columns.")
            return list(reader)
    except OSError as error:
        raise ValueError(f"Cannot read training CSV: {error}") from error


def train_from_files(
    csv_path: Path,
    provenance_path: Path,
    output_directory: Path,
    test_size: float = DEFAULT_TEST_SIZE,
    random_state: int = 42,
    validation_size: float = DEFAULT_VALIDATION_SIZE,
    approve_evaluation: bool = False,
    allow_synthetic_demo: bool = False,
) -> dict[str, Any]:
    provenance = _validate_provenance(
        provenance_path,
        allow_synthetic_demo=allow_synthetic_demo,
    )
    trained = train_and_evaluate(
        _read_csv(csv_path),
        test_size=test_size,
        random_state=random_state,
        validation_size=validation_size,
    )
    candidate_report = {
        "dataset": provenance,
        "input_sha256": {
            "csv": _sha256_file(csv_path),
            "provenance": _sha256_file(provenance_path),
        },
        "evaluation": trained["evaluation"],
    }
    evaluation_path = output_directory / "evaluation.json"
    output_directory.mkdir(parents=True, exist_ok=True)
    if not approve_evaluation:
        _write_json_atomically(evaluation_path, candidate_report)
        return {
            "dataset": provenance,
            "demonstration_only": provenance["source_type"] == "synthetic",
            "evaluation": trained["evaluation"],
            "artifacts_saved": False,
        }

    if not evaluation_path.is_file():
        _write_json_atomically(evaluation_path, candidate_report)
        raise ValueError(
            "No reviewed evaluation report exists. Inspect evaluation.json, then rerun "
            "with --approve-evaluation to promote this exact candidate."
        )
    previous_report = json.loads(evaluation_path.read_text(encoding="utf-8"))
    if previous_report != candidate_report:
        _write_json_atomically(evaluation_path, candidate_report)
        raise ValueError(
            "The dataset, provenance, or evaluation changed. Review the updated "
            "evaluation.json before approving the candidate."
        )

    metadata = {
        "model_type": "TF-IDF + Logistic Regression",
        "categories": list(CATEGORIES),
        "confidence_threshold": LOW_CONFIDENCE_THRESHOLD,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "scikit_learn_version": sklearn.__version__,
        "training_rows": trained["evaluation"]["split"]["group_counts"]["train"],
        "dataset_rows": trained["row_count"],
        "class_counts": trained["class_counts"],
        "dataset": provenance,
        "demonstration_only": provenance["source_type"] == "synthetic",
        "evaluation": trained["evaluation"],
    }
    _save_artifacts(output_directory, trained, metadata, candidate_report)
    metadata["artifacts_saved"] = True
    return metadata


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _save_artifacts(
    output_directory: Path,
    trained: dict[str, Any],
    metadata: dict[str, Any],
    evaluation_report: dict[str, Any] | None = None,
) -> None:
    artifacts = (
        ("vectorizer.joblib", trained["vectorizer"]),
        ("classifier.joblib", trained["classifier"]),
    )
    for filename, artifact in artifacts:
        temporary_path = output_directory / f".{filename}.tmp"
        joblib.dump(artifact, temporary_path)
        temporary_path.replace(output_directory / filename)
    _write_json_atomically(
        output_directory / "evaluation.json",
        evaluation_report or trained["evaluation"],
    )
    _write_json_atomically(output_directory / "model_metadata.json", metadata)


def _write_json_atomically(path: Path, value: dict[str, Any]) -> None:
    temporary_path = path.with_suffix(path.suffix + ".tmp")
    temporary_path.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    temporary_path.replace(path)


def load_artifacts(directory: Path | None = None) -> dict[str, Any]:
    model_directory = directory or Path(
        os.environ.get("NLP_MODEL_DIR", str(DEFAULT_MODEL_DIRECTORY))
    )
    required_files = (
        model_directory / "vectorizer.joblib",
        model_directory / "classifier.joblib",
        model_directory / "model_metadata.json",
    )
    if not all(path.is_file() for path in required_files):
        raise FileNotFoundError(
            f"Trained model artifacts are unavailable in {model_directory}."
        )
    metadata = json.loads(required_files[2].read_text(encoding="utf-8"))
    if metadata.get("categories") != list(CATEGORIES):
        raise ValueError("Model metadata does not match the supported categories.")
    classifier = joblib.load(required_files[1])
    vectorizer = joblib.load(required_files[0])
    if set(classifier.classes_) != set(CATEGORIES):
        raise ValueError("Trained classifier does not contain every supported category.")
    return {
        "classifier": classifier,
        "vectorizer": vectorizer,
        "metadata": metadata,
    }


def _severity_suggestion(text: str) -> dict[str, Any]:
    folded = preprocess_text(text)
    for severity, markers in _SEVERITY_MARKERS:
        matches = []
        for marker in markers:
            for match in re.finditer(re.escape(marker), folded):
                prefix = folded[max(0, match.start() - 48):match.start()]
                suffix = folded[match.end():match.end() + 40]
                negated_before = re.search(
                    r"\b(?:no|not|never|without|ruled out|no evidence of)"
                    r"(?:\W+\w+){0,3}\W*$",
                    prefix,
                )
                negated_after = re.match(
                    r"\s*(?:(?:was|were|is|are)\s+)?"
                    r"(?:not|never)\s+(?:detected|observed|confirmed|present|found)\b",
                    suffix,
                )
                if not negated_before and not negated_after:
                    matches.append(marker)
                    break
        if matches:
            return {
                "suggested_severity": severity,
                "severity_evidence": matches,
                "severity_explanation": (
                    f"Preliminary {severity} suggestion based on explicit impact "
                    f"language: {', '.join(matches)}."
                ),
            }
    return {
        "suggested_severity": None,
        "severity_evidence": [],
        "severity_explanation": (
            "No configured high-impact evidence phrases were found; assign severity "
            "using analyst assessment."
        ),
    }


def _keywords_for_prediction(
    text: str,
    category: str,
    classifier: LogisticRegression,
    vectorizer: TfidfVectorizer,
    limit: int = 8,
) -> list[str]:
    vector = vectorizer.transform([text])
    if not vector.nnz:
        return []
    class_index = list(classifier.classes_).index(category)
    coefficients = classifier.coef_[class_index]
    contributions = [
        (float(coefficients[index] * value), index)
        for index, value in zip(vector.indices, vector.data)
        if coefficients[index] > 0
    ]
    contributions.sort(key=lambda item: (-item[0], item[1]))
    feature_names = vectorizer.get_feature_names_out()
    return [str(feature_names[index]) for _, index in contributions[:limit]]


def predict_incident(
    title: str,
    description: str,
    artifacts: dict[str, Any],
) -> dict[str, Any]:
    text = preprocess_text(f"{title} {description}")
    vector = artifacts["vectorizer"].transform([text])
    classifier = artifacts["classifier"]
    probabilities = classifier.predict_proba(vector)[0]
    best_index = int(probabilities.argmax())
    category = str(classifier.classes_[best_index])
    confidence = round(float(probabilities[best_index]), 4)
    return {
        "predicted_category": category,
        "confidence": confidence,
        "manual_review_required": confidence < LOW_CONFIDENCE_THRESHOLD,
        "confidence_note": (
            "This is an uncalibrated model probability, not a guarantee of correctness. "
            "Confirm or change the category before saving."
        ),
        "extracted_keywords": _keywords_for_prediction(
            text,
            category,
            classifier,
            artifacts["vectorizer"],
        ),
        **_severity_suggestion(text),
    }
