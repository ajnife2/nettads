"""
evaluate.py
-----------
Reload the trained models and the ToN_IoT test split, then produce the
figures that go straight into your report:

  reports/confusion_matrix_binary.png
  reports/confusion_matrix_multiclass.png
  reports/feature_importances_top20.png
  reports/roc_curve_binary.png

Run:
  python -m nids.evaluate data/raw/ton_iot/Train_Test_Network.csv
"""
from __future__ import annotations

import sys
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")   # no display needed - we only save PNGs
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    ConfusionMatrixDisplay, RocCurveDisplay, confusion_matrix,
)
from sklearn.model_selection import train_test_split

from nids.dataset_loader import load_ton_iot
from nids.features import build_features
from nids.schema import LABEL_BINARY, LABEL_MULTI

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR   = PROJECT_ROOT / "models"
REPORTS_DIR  = PROJECT_ROOT / "reports"
REPORTS_DIR.mkdir(exist_ok=True)

RANDOM_STATE = 42
TEST_SIZE    = 0.20


def main(csv_path: str) -> None:
    print("Loading data and models ...")
    df = load_ton_iot(csv_path)
    X  = build_features(df)
    yb = df[LABEL_BINARY].astype(int).values
    ym = df[LABEL_MULTI].astype("string").fillna("normal").values

    # Recreate the exact same split as train.py (same seed/size/stratify).
    _, X_test, _, yb_test, _, ym_test = train_test_split(
        X, yb, ym, test_size=TEST_SIZE, stratify=yb, random_state=RANDOM_STATE,
    )

    rf_bin   = joblib.load(MODELS_DIR / "rf_binary.joblib")
    rf_multi = joblib.load(MODELS_DIR / "rf_multiclass.joblib")
    le       = joblib.load(MODELS_DIR / "label_encoder.joblib")

    # ---- 1) Binary confusion matrix (counts + percentages) ---------------
    yb_pred = rf_bin.predict(X_test)
    cm = confusion_matrix(yb_test, yb_pred)
    fig, ax = plt.subplots(figsize=(5, 4))
    ConfusionMatrixDisplay(cm, display_labels=["benign", "attack"]).plot(
        ax=ax, cmap="Blues", colorbar=False, values_format="d")
    ax.set_title("Binary classification - confusion matrix")
    fig.tight_layout()
    fig.savefig(REPORTS_DIR / "confusion_matrix_binary.png", dpi=150)
    plt.close(fig)

    # ---- 2) ROC curve ----------------------------------------------------
    fig, ax = plt.subplots(figsize=(5, 4))
    RocCurveDisplay.from_estimator(rf_bin, X_test, yb_test, ax=ax)
    ax.plot([0, 1], [0, 1], "k--", linewidth=1)
    ax.set_title("Binary classification - ROC curve")
    fig.tight_layout()
    fig.savefig(REPORTS_DIR / "roc_curve_binary.png", dpi=150)
    plt.close(fig)

    # ---- 3) Multi-class confusion matrix ---------------------------------
    mask_test = pd.Series(ym_test).isin(le.classes_).values
    ym_test_enc = le.transform(ym_test[mask_test])
    ym_pred_enc = rf_multi.predict(X_test[mask_test])
    cm_m = confusion_matrix(ym_test_enc, ym_pred_enc)
    fig, ax = plt.subplots(figsize=(8, 7))
    ConfusionMatrixDisplay(cm_m, display_labels=le.classes_).plot(
        ax=ax, cmap="Blues", colorbar=False, values_format="d",
        xticks_rotation=45)
    ax.set_title("Multi-class classification - confusion matrix")
    fig.tight_layout()
    fig.savefig(REPORTS_DIR / "confusion_matrix_multiclass.png", dpi=150)
    plt.close(fig)

    # ---- 4) Top-20 feature importances ----------------------------------
    imp = (pd.Series(rf_bin.feature_importances_, index=X.columns)
             .sort_values(ascending=True).tail(20))
    fig, ax = plt.subplots(figsize=(7, 6))
    imp.plot.barh(ax=ax)
    ax.set_title("Top 20 feature importances (binary RF)")
    ax.set_xlabel("importance")
    fig.tight_layout()
    fig.savefig(REPORTS_DIR / "feature_importances_top20.png", dpi=150)
    plt.close(fig)

    print(f"Figures written to {REPORTS_DIR.relative_to(PROJECT_ROOT)}/")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m nids.evaluate <path/to/Train_Test_Network.csv>")
        sys.exit(1)
    main(sys.argv[1])