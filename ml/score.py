import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import joblib
from mysql.connector import Error

from .db import connect, get_model, save_prediction, unscored_rows
from .model import FEATURE_VERSION, NAME, model_environment, score_events


def load_model(path, version, registered):
    artifact = path.read_bytes()
    if sha256(artifact).hexdigest() != registered["artifact_sha256"]:
        raise ValueError("Artifact checksum differs from the registered detector")

    # Only use locally trained artifacts from a trusted registry.
    bundle = joblib.load(BytesIO(artifact))
    if (bundle["name"] != NAME or bundle["version"] != version
            or bundle["feature_version"] != FEATURE_VERSION
            or registered["feature_version"] != FEATURE_VERSION
            or bundle["source_id"] != registered["source_id"]
            or bundle["threshold"] != registered["threshold"]):
        raise ValueError("Artifact metadata differs from the registered detector or feature schema")
    if bundle["environment"] != model_environment():
        raise ValueError("Use the same Python and model dependency versions as training")
    return bundle["pipeline"]


def main():
    parser = argparse.ArgumentParser(description="Score unprocessed flows and create anomaly alerts")
    parser.add_argument("--version", required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--batch-size", type=int, default=500)
    args = parser.parse_args()
    if args.batch_size < 1:
        parser.error("--batch-size must be positive")

    predictions = alerts = 0
    try:
        with connect() as conn:
            detector = get_model(conn, args.version)
            if detector is None:
                raise ValueError("No trained model is registered for this detector version")
            pipeline = load_model(args.artifact, args.version, detector)
            detector_id = detector["detector_id"]
            threshold = float(detector["threshold"])
            while rows := unscored_rows(conn, detector_id, detector["source_id"], args.batch_size):
                scores = score_events(pipeline, rows)
                for row, value in zip(rows, scores, strict=True):
                    score = float(value)
                    is_anomaly = score > threshold
                    if save_prediction(conn, detector_id, row["event_id"], score, is_anomaly):
                        predictions += 1
                        alerts += int(is_anomaly)
    except (Error, KeyError, OSError, ValueError) as exc:
        parser.exit(1, f"Scoring stopped after {predictions} predictions and {alerts} alerts: {exc}\n")

    print(f"Saved {predictions} predictions and {alerts} alerts for {NAME} {args.version}")


if __name__ == "__main__":
    main()
