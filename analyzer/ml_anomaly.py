"""Version 2.0: Machine-learning behavioral anomaly detection using Isolation Forest."""

from __future__ import annotations

from typing import Any, Dict, List

import pandas as pd
from sklearn.ensemble import IsolationForest


def detect_ml_anomalies(
    ip_risks: List[Dict[str, Any]],
    contamination: float = 0.25,
) -> List[Dict[str, Any]]:
    """Identify behavioral outliers across IP activity profiles using Isolation Forest.

    Requires at least 4 distinct IP profiles to fit the model reliably.
    Returns a list of anomaly records sorted by most anomalous first.
    """
    if not ip_risks or len(ip_risks) < 4:
        return []

    df = pd.DataFrame(ip_risks)
    feature_cols = ["failed_attempts", "suspicious_requests", "unique_ports"]
    for col in feature_cols:
        if col not in df.columns:
            df[col] = 0

    X = df[feature_cols].fillna(0).astype(float)
    if X.sum().sum() == 0:
        return []

    model = IsolationForest(
        contamination=min(max(contamination, 0.05), 0.45),
        random_state=42,
        n_estimators=100,
    )
    preds = model.fit_predict(X)
    scores = model.decision_function(X)

    anomalies: List[Dict[str, Any]] = []
    for idx, pred in enumerate(preds):
        row = df.iloc[idx]
        is_anomaly = int(pred) == -1
        # Only flag as behavioral anomaly if the IP actually has non-zero suspicious activity
        activity_sum = (
            int(row["failed_attempts"])
            + int(row["suspicious_requests"])
            + int(row["unique_ports"])
        )
        if is_anomaly and activity_sum > 0:
            anomalies.append(
                {
                    "ip": str(row["ip"]),
                    "anomaly_score": round(float(-scores[idx]), 4),
                    "failed_attempts": int(row["failed_attempts"]),
                    "suspicious_requests": int(row["suspicious_requests"]),
                    "unique_ports": int(row["unique_ports"]),
                    "reason": (
                        f"ML IsolationForest behavioral outlier "
                        f"(failed={int(row['failed_attempts'])}, "
                        f"web_suspicious={int(row['suspicious_requests'])}, "
                        f"ports={int(row['unique_ports'])})"
                    ),
                }
            )

    anomalies.sort(key=lambda a: a["anomaly_score"], reverse=True)
    return anomalies
