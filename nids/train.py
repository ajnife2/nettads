"""
train.py
--------
Train the two models used by the project and save them to models/.

Produces:
  models/rf_binary.joblib        -- RandomForest: attack vs. benign
  models/rf_multiclass.joblib    -- RandomForest: which kind of attack
  models/iforest_benign.joblib   -- IsolationForest: anomaly score vs. benign
  models/label_encoder.joblib    -- Maps attack_type strings <-> integers
  models/feature_schema.json     -- Exact feature order (prevents skew)
  reports/                        -- confusion matrices, classification reports

Run:
  python -m nids.train data/raw/ton_iot/Train_Test_Network.csv
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    classification_report, confusion_matrix,
    f1_score, roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from nids.dataset_loader import load_ton_iot
from nids.features import build_features, feature_names
from nids.schema import LABEL_BINARY, LABEL_MULTI

# ---------- paths ----------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR   = PROJECT_ROOT / "models"
REPORTS_DIR  = PROJECT_ROOT / "reports"
MODELS_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

# ---------- reproducibility ------------------------------------------------
RANDOM_STATE = 42
TEST_SIZE    = 0.20      # 80/20 train/test split
MIN_PER_CLASS = 200      # drop attack types too rare to learn (mitm = 1043 stays;
                         # any sub-class below this is dropped from multi-class only)


def _save_report(name: str, text: str) -> None:
    path = REPORTS_DIR / name
    path.write_text(text)
    print(f"  saved -> {path.relative_to(PROJECT_ROOT)}")


def main(csv_path: str) -> None:
    print(f"[1/6] Loading dataset: {csv_path}")
    t0 = time.time()
    df = load_ton_iot(csv_path)
    print(f"      {len(df):,} rows loaded in {time.time()-t0:.1f}s")

    # ---- 2) Build features ------------------------------------------------
    print("[2/6] Building features ...")
    X = build_features(df)
    feat_names = list(X.columns)
    print(f"      {X.shape[1]} features per connection")

    y_binary = df[LABEL_BINARY].astype(int).values
    y_multi_raw = df[LABEL_MULTI].astype("string").fillna("normal").values

    # ---- 3) Train/test split (stratified on binary label) -----------------
    # Stratify = both splits keep the same attack/benign proportion.
    print(f"[3/6] Train/test split  (test_size={TEST_SIZE}, stratified)")
    X_train, X_test, yb_train, yb_test, ym_train, ym_test = train_test_split(
        X, y_binary, y_multi_raw,
        test_size=TEST_SIZE, stratify=y_binary, random_state=RANDOM_STATE,
    )
    print(f"      train={len(X_train):,}  test={len(X_test):,}")

    # =======================================================================
    # Model A - Binary Random Forest (attack vs. benign)
    # =======================================================================
    print("[4/6] Training binary RandomForest ...")
    t0 = time.time()
    rf_bin = RandomForestClassifier(
        n_estimators=200,       # 200 trees - good balance of speed vs. quality
        max_depth=None,         # grow until pure; forests resist overfitting
        min_samples_leaf=2,     # avoid 1-sample leaves (slightly smoother)
        n_jobs=-1,              # use every CPU core
        class_weight="balanced",# counter the 76/24 class imbalance
        random_state=RANDOM_STATE,
    )
    rf_bin.fit(X_train, yb_train)
    print(f"      done in {time.time()-t0:.1f}s")

    yb_pred  = rf_bin.predict(X_test)
    yb_proba = rf_bin.predict_proba(X_test)[:, 1]      # P(attack)
    report_bin = classification_report(
        yb_test, yb_pred, target_names=["benign", "attack"], digits=4,
    )
    cm_bin  = confusion_matrix(yb_test, yb_pred)
    auc_bin = roc_auc_score(yb_test, yb_proba)
    f1_bin  = f1_score(yb_test, yb_pred)

    print("\n  === Binary results ===")
    print(report_bin)
    print(f"  Confusion matrix (rows=true, cols=pred)\n"
          f"            pred_benign  pred_attack\n"
          f"  benign    {cm_bin[0,0]:>11}  {cm_bin[0,1]:>11}\n"
          f"  attack    {cm_bin[1,0]:>11}  {cm_bin[1,1]:>11}")
    print(f"  ROC-AUC = {auc_bin:.4f}   F1(attack) = {f1_bin:.4f}")

    _save_report("binary_classification_report.txt",
                 report_bin
                 + f"\nConfusion matrix:\n{cm_bin}\n"
                 + f"\nROC-AUC = {auc_bin:.4f}\nF1 = {f1_bin:.4f}\n")

    # Feature importances - a key artefact for your defense.
    imp = (pd.Series(rf_bin.feature_importances_, index=feat_names)
             .sort_values(ascending=False))
    print("\n  Top 15 features (binary model):")
    print(imp.head(15).to_string())
    imp.to_csv(REPORTS_DIR / "feature_importances_binary.csv",
               header=["importance"])

    # =======================================================================
    # Model B - Multi-class Random Forest (which kind of attack)
    # =======================================================================
    print("\n[5/6] Training multi-class RandomForest ...")

    # Drop classes that are too rare in TRAIN to be learnable.
    # (They remain in the binary model as attacks; we just can't name them.)
    counts = pd.Series(ym_train).value_counts()
    keep_classes = counts[counts >= MIN_PER_CLASS].index
    mask_train = pd.Series(ym_train).isin(keep_classes).values
    mask_test  = pd.Series(ym_test ).isin(keep_classes).values
    print(f"      classes kept: {sorted(keep_classes)}")
    dropped = sorted(set(ym_train) - set(keep_classes))
    if dropped:
        print(f"      classes dropped (<{MIN_PER_CLASS} samples): {dropped}")

    le = LabelEncoder().fit(ym_train[mask_train])
    ym_train_enc = le.transform(ym_train[mask_train])
    ym_test_enc  = le.transform(ym_test [mask_test ])

    t0 = time.time()
    rf_multi = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_leaf=2,
        n_jobs=-1,
        class_weight="balanced",
        random_state=RANDOM_STATE,
    )
    rf_multi.fit(X_train[mask_train], ym_train_enc)
    print(f"      done in {time.time()-t0:.1f}s")

    ym_pred_enc = rf_multi.predict(X_test[mask_test])
    report_multi = classification_report(
        ym_test_enc, ym_pred_enc,
        target_names=le.classes_, digits=4, zero_division=0,
    )
    cm_multi = confusion_matrix(ym_test_enc, ym_pred_enc)

    print("\n  === Multi-class results ===")
    print(report_multi)
    print("  Confusion matrix (rows=true, cols=pred), label order:")
    print(" ", list(le.classes_))
    print(cm_multi)

    _save_report("multiclass_classification_report.txt",
                 report_multi
                 + f"\nClass order: {list(le.classes_)}\n"
                 + f"Confusion matrix:\n{cm_multi}\n")

    # =======================================================================
    # Model C - Isolation Forest on BENIGN ONLY (anomaly detector)
    # =======================================================================
    print("\n[6/6] Training IsolationForest on benign traffic only ...")
    X_benign = X_train[yb_train == 0]
    print(f"      benign training samples: {len(X_benign):,}")

    t0 = time.time()
    iforest = IsolationForest(
        n_estimators=200,
        contamination="auto",   # let sklearn pick its threshold
        max_samples=min(len(X_benign), 50_000),
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )
    iforest.fit(X_benign)
    print(f"      done in {time.time()-t0:.1f}s")

    # Convert IF's native output into "P(anomaly)" in [0,1] so the dashboard
    # can treat it comparably to the RF probability.
    scores = -iforest.score_samples(X_test)         # higher = more anomalous
    s_min, s_max = scores.min(), scores.max()
    anomaly_prob = (scores - s_min) / (s_max - s_min + 1e-9)
    # Treat top 10% of scores as "anomalous" for a quick evaluation vs. labels.
    thr = np.quantile(anomaly_prob, 0.90)
    yb_pred_if = (anomaly_prob >= thr).astype(int)
    auc_if = roc_auc_score(yb_test, anomaly_prob)
    print(f"  IsolationForest ROC-AUC vs. binary label: {auc_if:.4f}")
    print("  (Lower than RF is expected - IF never saw labels; its job is to")
    print("   flag NOVEL anomalies the RF has never been trained on.)")

    # =======================================================================
    # Persist everything the detector will need
    # =======================================================================
    print("\nSaving models and schema ...")
    joblib.dump(rf_bin,    MODELS_DIR / "rf_binary.joblib")
    joblib.dump(rf_multi,  MODELS_DIR / "rf_multiclass.joblib")
    joblib.dump(iforest,   MODELS_DIR / "iforest_benign.joblib")
    joblib.dump(le,        MODELS_DIR / "label_encoder.joblib")
    (MODELS_DIR / "feature_schema.json").write_text(
        json.dumps({
            "feature_names":     feat_names,
            "n_features":        len(feat_names),
            "trained_on":        str(Path(csv_path).name),
            "random_state":      RANDOM_STATE,
            "sklearn_notes":     "RF binary + multi-class, IF on benign only",
        }, indent=2)
    )
    print(f"  models/      -> {len(list(MODELS_DIR.glob('*.joblib')))} files")
    print(f"  reports/     -> {len(list(REPORTS_DIR.glob('*')))} files")
    print("\nDone.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m nids.train <path/to/Train_Test_Network.csv>")
        sys.exit(1)
    main(sys.argv[1])