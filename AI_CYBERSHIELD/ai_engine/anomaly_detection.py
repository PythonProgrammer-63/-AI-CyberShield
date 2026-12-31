"""Pure-Python statistical anomaly detector (entropy, MAD z-score) with optional scikit-learn hook."""

from __future__ import annotations

import math
import statistics
from collections import Counter
from dataclasses import dataclass


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


@dataclass(frozen=True)
class AnomalyResult:
    anomalies_found: int
    robust_z_outliers: tuple[float, ...]
    mean_value: float
    median_value: float
    used_sklearn: bool
    summary: str


class AnomalyDetector:
    """Detects numeric/behavioral outliers using robust MAD z-scores or optional IsolationForest."""

    def __init__(self, z_threshold: float = 3.0) -> None:
        self._z_threshold = z_threshold

    def detect_numeric_outliers(self, values: list[float]) -> AnomalyResult:
        if len(values) < 4:
            return AnomalyResult(
                anomalies_found=0,
                robust_z_outliers=(),
                mean_value=round(statistics.fmean(values), 2) if values else 0.0,
                median_value=round(statistics.median(values), 2) if values else 0.0,
                used_sklearn=False,
                summary="Need at least 4 observations for reliable statistical anomaly detection.",
            )

        med = statistics.median(values)
        deviations = [abs(v - med) for v in values]
        mad = statistics.median(deviations)
        outliers: list[float] = []
        used_sklearn = False

        if mad > 0:
            for v in values:
                robust_z = 0.6745 * (v - med) / mad
                if abs(robust_z) >= self._z_threshold:
                    outliers.append(v)
        else:
            # Fallback to standard deviation when MAD collapses to zero.
            stdev = statistics.pstdev(values)
            if stdev > 0:
                for v in values:
                    if abs((v - med) / stdev) >= self._z_threshold:
                        outliers.append(v)

        try:
            from sklearn.ensemble import IsolationForest  # type: ignore

            if len(values) >= 8:
                model = IsolationForest(contamination="auto", random_state=42)
                preds = model.fit_predict([[v] for v in values])
                used_sklearn = True
                for v, pred in zip(values, preds):
                    if pred == -1 and v not in outliers:
                        outliers.append(v)
        except ImportError:
            pass

        summary = (
            f"Detected {len(outliers)} statistical outlier(s) out of {len(values)} sample(s)."
            if outliers
            else f"No statistical outliers detected across {len(values)} sample(s)."
        )
        return AnomalyResult(
            anomalies_found=len(outliers),
            robust_z_outliers=tuple(outliers),
            mean_value=round(statistics.fmean(values), 2),
            median_value=round(med, 2),
            used_sklearn=used_sklearn,
            summary=summary,
        )
