from decimal import Decimal, ROUND_HALF_UP
from importlib.metadata import version
import platform

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder


NAME = "iforest-flows"
FEATURE_VERSION = "flow-v1"
NUMERIC = ("duration_s", "bytes_out", "bytes_in", "pkts_out", "pkts_in")
CATEGORICAL = ("protocol", "service", "conn_state")


def features(row):
    numeric = tuple(float(row[key]) if row[key] is not None else None for key in NUMERIC)
    if any(value is not None and (not np.isfinite(value) or value < 0) for value in numeric):
        raise ValueError(f"Event {row['event_id']} contains an invalid flow measurement")
    categories = tuple((row[key] or "").strip().lower() or "unknown" for key in CATEGORICAL)
    return numeric + categories


def fit_detector(benign_rows):
    # SQL supplies chronological order. Keep the earliest representative of each pattern.
    unique = {}
    for row in benign_rows:
        unique.setdefault(features(row), row["event_id"])
    if len(unique) < 10:
        raise ValueError("Training requires at least 10 distinct benign flow patterns before the cutoff")

    split = len(unique) * 4 // 5
    inputs = np.asarray(list(unique), dtype=object)
    train = inputs[:split]
    if any(all(value is None for value in column) for column in train[:, :len(NUMERIC)].T):
        raise ValueError("Each numeric feature needs at least one training value")

    preprocess = ColumnTransformer([
        ("numeric", Pipeline([
            ("impute", SimpleImputer(missing_values=np.nan, strategy="median")),
            ("log", FunctionTransformer(np.log1p)),
        ]), list(range(len(NUMERIC)))),
        ("categorical", OneHotEncoder(handle_unknown="ignore"),
         list(range(len(NUMERIC), len(NUMERIC) + len(CATEGORICAL)))),
    ])
    pipeline = Pipeline([
        ("preprocess", preprocess),
        ("model", IsolationForest(n_estimators=300, random_state=42)),
    ])
    pipeline.fit(train)
    calibration_scores = -pipeline.score_samples(inputs[split:])
    threshold = rounded_score(np.quantile(calibration_scores, 0.995))
    event_ids = list(unique.values())
    return pipeline, threshold, event_ids[:split], event_ids[split:]


def rounded_score(score):
    return Decimal(str(score)).quantize(Decimal("0.00001"), rounding=ROUND_HALF_UP)


def score_events(pipeline, rows):
    return -pipeline.score_samples(np.asarray([features(row) for row in rows], dtype=object))


def model_environment():
    return {
        "python": platform.python_version(),
        **{name: version(name) for name in ("numpy", "scipy", "scikit-learn", "joblib", "threadpoolctl")},
    }
