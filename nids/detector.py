"""
detector.py
-----------
Load the trained models + feature schema ONCE, then expose a predict()
function that turns a DataFrame of connection records (CORE_COLUMNS shape)
into a DataFrame of verdicts.

Prevents train/serve skew by re-aligning the live feature matrix to the
exact feature order saved in models/feature_schema.json.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from nids.features import build_features

import os
_CLOUD = os.environ.get("NETTADS_CLOUD") == "1"
MODELS_DIR = PROJECT_ROOT / ("demo" if _CLOUD else "models")

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR   = PROJECT_ROOT / "models"

# ---- Alert policy (tweak in one place) ------------------------------------
# A connection is alerted on if:
#   * binary RF says attack with probability >= RF_THRESHOLD, OR
#   * Isolation Forest anomaly score >= IF_THRESHOLD
RF_THRESHOLD = 0.70
IF_THRESHOLD = 0.85


@dataclass
class Detector:
    rf_binary:     object
    rf_multiclass: object
    iforest:       object
    label_encoder: object
    feature_names: list[str]

    @classmethod
    def load(cls) -> "Detector":
        schema = json.loads((MODELS_DIR / "feature_schema.json").read_text())
        return cls(
            rf_binary     = joblib.load(MODELS_DIR / "rf_binary.joblib"),
            rf_multiclass = joblib.load(MODELS_DIR / "rf_multiclass.joblib"),
            iforest       = joblib.load(MODELS_DIR / "iforest_benign.joblib"),
            label_encoder = joblib.load(MODELS_DIR / "label_encoder.joblib"),
            feature_names = schema["feature_names"],
        )

    # --------------------------------------------------------------------
    def _align(self, X: pd.DataFrame) -> pd.DataFrame:
        """Force X to have EXACTLY the feature columns the model expects,
        in the same order. Missing columns become 0; extras are dropped."""
        missing = [c for c in self.feature_names if c not in X.columns]
        for c in missing:
            X[c] = 0.0
        return X[self.feature_names]

    # --------------------------------------------------------------------
    def predict(self, df_core: pd.DataFrame) -> pd.DataFrame:
        """
        df_core : DataFrame with CORE_COLUMNS (output of zeek_parser).
        Returns : DataFrame indexed like df_core with columns
                  [rf_attack_prob, rf_verdict, rf_attack_type,
                   iforest_score, is_alert, alert_reason]
        """
        if len(df_core) == 0:
            return pd.DataFrame(columns=[
                "rf_attack_prob", "rf_verdict", "rf_attack_type",
                "iforest_score", "is_alert", "alert_reason",
            ])

        X = self._align(build_features(df_core))

        # ---- Binary RF: P(attack) -------------------------------------
        proba = self.rf_binary.predict_proba(X)[:, 1]
        verdict = np.where(proba >= 0.5, "attack", "benign")

        # ---- Multi-class RF: only interpret when binary says attack ---
        multi_pred = self.rf_multiclass.predict(X)
        multi_lbl  = self.label_encoder.inverse_transform(multi_pred)
        attack_type = np.where(verdict == "attack", multi_lbl, "")

        # ---- Isolation Forest: anomaly score normalised to 0..1 -------
        raw = -self.iforest.score_samples(X)
        lo, hi = raw.min(), raw.max()
        if_score = (raw - lo) / (hi - lo + 1e-9)

        # ---- Alert policy ---------------------------------------------
        rf_flag = proba       >= RF_THRESHOLD
        if_flag = if_score    >= IF_THRESHOLD
        is_alert = (rf_flag | if_flag).astype(int)

        reasons = []
        for p, s, rfF, ifF, at in zip(proba, if_score, rf_flag, if_flag, attack_type):
            bits = []
            if rfF: bits.append(f"RF={p:.2f} ({at or 'attack'})")
            if ifF: bits.append(f"IF={s:.2f}")
            reasons.append(" | ".join(bits))

        return pd.DataFrame({
            "rf_attack_prob":  proba,
            "rf_verdict":      verdict,
            "rf_attack_type":  attack_type,
            "iforest_score":   if_score,
            "is_alert":        is_alert,
            "alert_reason":    reasons,
        }, index=df_core.index)


if __name__ == "__main__":
    # `python -m nids.detector data/zeek_logs/conn.log`
    # One-shot classification of an existing conn.log, no DB writes.
    import sys
    from nids.zeek_parser import load_zeek_conn_log
    det = Detector.load()
    core = load_zeek_conn_log(sys.argv[1])
    out  = det.predict(core)
    print(out.head(20).to_string())
    print(f"\n{int(out['is_alert'].sum())}/{len(out)} alerts")