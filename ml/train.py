import argparse
from datetime import datetime
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import joblib
from mysql.connector import Error

from .db import connect, get_model, register_model, training_rows
from .model import FEATURE_VERSION, NAME, fit_detector, model_environment


def main():
    parser = argparse.ArgumentParser(description="Train and register a flow anomaly detector")
    parser.add_argument("--source-id", type=int, required=True)
    parser.add_argument("--before", type=datetime.fromisoformat, required=True,
                        help="Exclusive training cutoff in the same time zone as log_event.event_ts")
    parser.add_argument("--version", required=True, help="New detector version, up to 20 characters")
    parser.add_argument("--artifact", type=Path, required=True, help="Path for a new local .joblib file")
    args = parser.parse_args()
    if not 0 < args.source_id <= 65535:
        parser.error("--source-id must be between 1 and 65535")
    if args.before.tzinfo is not None:
        parser.error("--before must use the database event time zone with no offset suffix")
    if not args.version.strip() or args.version != args.version.strip() or len(args.version) > 20:
        parser.error("--version must have 1 to 20 characters with no leading or trailing spaces")

    try:
        with connect() as conn:
            if get_model(conn, args.version) is not None:
                raise ValueError("This detector version already exists. Choose a new version to retrain.")
            pipeline, threshold, train_ids, calibration_ids = fit_detector(
                training_rows(conn, args.source_id, args.before)
            )
            bundle = {
                "name": NAME,
                "version": args.version,
                "feature_version": FEATURE_VERSION,
                "source_id": args.source_id,
                "before": args.before.isoformat(),
                "threshold": threshold,
                "environment": model_environment(),
                "train_event_ids": train_ids,
                "calibration_event_ids": calibration_ids,
                "pipeline": pipeline,
            }
            buffer = BytesIO()
            joblib.dump(bundle, buffer, compress=3)
            artifact = buffer.getvalue()
            args.artifact.parent.mkdir(parents=True, exist_ok=True)
            with args.artifact.open("xb") as file:
                file.write(artifact)
            detector_id = register_model(conn, args.version, args.source_id, threshold,
                                         sha256(artifact).hexdigest())
    except (Error, KeyError, OSError, ValueError) as exc:
        parser.exit(1, f"Training failed: {exc}\n")

    print(f"Registered {NAME} {args.version} (ID {detector_id}) with threshold {threshold}")
    print(f"Training flows: {len(train_ids)}, calibration flows: {len(calibration_ids)}")
    print(f"Artifact: {args.artifact}")


if __name__ == "__main__":
    main()
