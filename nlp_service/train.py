import argparse
from pathlib import Path

from nlp_service.model import (
    DEFAULT_MODEL_DIRECTORY,
    DEFAULT_TEST_SIZE,
    DEFAULT_VALIDATION_SIZE,
    train_from_files,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train CyberShield's TF-IDF and Logistic Regression classifier."
    )
    parser.add_argument("--csv", required=True, type=Path)
    parser.add_argument("--provenance", required=True, type=Path)
    parser.add_argument("--output", type=Path, default=DEFAULT_MODEL_DIRECTORY)
    parser.add_argument("--test-size", type=float, default=DEFAULT_TEST_SIZE)
    parser.add_argument("--validation-size", type=float, default=DEFAULT_VALIDATION_SIZE)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--approve-evaluation",
        action="store_true",
        help="Promote a candidate only if its inputs and evaluation match a prior report.",
    )
    parser.add_argument(
        "--allow-synthetic-demo",
        action="store_true",
        help="Allow explicitly marked synthetic data for demonstration artifacts only.",
    )
    args = parser.parse_args()

    metadata = train_from_files(
        args.csv,
        args.provenance,
        args.output,
        test_size=args.test_size,
        random_state=args.seed,
        validation_size=args.validation_size,
        approve_evaluation=args.approve_evaluation,
        allow_synthetic_demo=args.allow_synthetic_demo,
    )
    print(f"Evaluation: {args.output / 'evaluation.json'}")
    if metadata["artifacts_saved"]:
        print(f"Verified model artifacts saved to {args.output}")
        print(f"Training examples: {metadata['training_rows']}")
    else:
        print("Evaluation only; inspect the report and rerun with --approve-evaluation to promote.")


if __name__ == "__main__":
    main()
