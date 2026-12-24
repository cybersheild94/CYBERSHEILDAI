"""Train a conservative URL-only phishing classifier.

Source convention for UCI PhiUSIIL: 0=phishing, 1=legitimate.
Application convention: 1=phishing. A URL-only model cannot prove a site safe;
the inference layer therefore uses conservative SAFE / REVIEW / HIGH RISK bands.
"""
import argparse
import json
import os
from datetime import datetime, timezone
from urllib.parse import urlparse

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix,
    precision_score, recall_score, f1_score, roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit

from ml_features import extract_features, FEATURE_NAMES

BASE = os.path.dirname(os.path.abspath(__file__))


def load_source(path=None):
    if path:
        df = pd.read_csv(path)
        cols = {str(c).strip().lower(): c for c in df.columns}
        url_col = cols.get("url")
        label_col = cols.get("label") or cols.get("class") or cols.get("target")
        if url_col is None or label_col is None:
            raise ValueError("CSV must contain URL and Label/Class/Target columns.")
        return df[url_col].astype(str), pd.to_numeric(df[label_col], errors="raise")

    from ucimlrepo import fetch_ucirepo
    dataset = fetch_ucirepo(id=967)
    X, y = dataset.data.features, dataset.data.targets
    xcols = {str(c).strip().lower(): c for c in X.columns}
    ycols = {str(c).strip().lower(): c for c in y.columns}
    if "url" not in xcols:
        raise ValueError("UCI response does not expose the expected URL column.")
    label_col = ycols.get("label") or y.columns[0]
    return X[xcols["url"]].astype(str), pd.to_numeric(y[label_col], errors="raise")


def hostname_group(value):
    raw = str(value).strip()
    candidate = raw if "://" in raw else "http://" + raw
    try:
        host = (urlparse(candidate).hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    return host.removeprefix("www.") or raw.lower()


def grouped_holdout(X, y, groups, test_size=0.20, random_state=42):
    """Find a host-isolated holdout containing both labels."""
    for seed in range(random_state, random_state + 100):
        splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=seed)
        train_idx, test_idx = next(splitter.split(X, y, groups))
        if y.iloc[train_idx].nunique() == 2 and y.iloc[test_idx].nunique() == 2:
            return train_idx, test_idx, seed
    raise ValueError(
        "Could not create a hostname-isolated train/test split containing both classes. "
        "Provide a larger dataset with more distinct phishing and legitimate hosts."
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--fetch-uci", action="store_true")
    parser.add_argument("--csv", help="CSV with URL and binary Label/Class/Target")
    parser.add_argument("--trees", type=int, default=500)
    args = parser.parse_args()
    if not args.fetch_uci and not args.csv:
        parser.error("Use --fetch-uci or --csv.")
    if args.trees < 100:
        parser.error("--trees should be at least 100 for a more stable model.")

    urls, source_labels = load_source(args.csv)
    numeric_labels = source_labels.astype(int)
    if not set(numeric_labels.unique()).issubset({0, 1}):
        raise ValueError("Labels must be binary 0/1.")
    # UCI PhiUSIIL: 0 phishing, 1 legitimate -> app: 1 phishing, 0 legitimate.
    labels = (numeric_labels == 0).astype(int)

    features = pd.DataFrame(
        [extract_features(u) for u in urls],
        columns=FEATURE_NAMES,
    )
    valid = features.notna().all(axis=1) & urls.notna() & urls.str.strip().ne("")
    features = features.loc[valid].reset_index(drop=True)
    labels = labels.loc[valid].reset_index(drop=True)
    urls = urls.loc[valid].reset_index(drop=True)
    groups = urls.map(hostname_group)

    if len(features) < 100 or labels.nunique() != 2:
        raise ValueError("Need at least 100 valid URLs and examples from both classes.")

    train_idx, test_idx, split_seed = grouped_holdout(features, labels, groups)
    X_train, X_test = features.iloc[train_idx], features.iloc[test_idx]
    y_train, y_test = labels.iloc[train_idx], labels.iloc[test_idx]

    # Avoid aggressive class weighting: it can inflate phishing probabilities
    # and incorrectly flag ordinary legitimate sites.
    model = ExtraTreesClassifier(
        n_estimators=args.trees,
        min_samples_leaf=3,
        max_features=0.85,
        class_weight=None,
        n_jobs=-1,
        random_state=42,
    )
    print(f"Training on {len(X_train):,} URLs; hostname-isolated test: {len(X_test):,}.")
    model.fit(X_train, y_train)

    phishing_idx = list(model.classes_).index(1)
    probability = model.predict_proba(X_test)[:, phishing_idx]
    # Conservative three-way policy: uncertain cases are REVIEW, not SAFE or HIGH RISK.
    pred = np.where(probability >= 0.80, 1, np.where(probability <= 0.15, 0, -1))
    evaluated = pred != -1
    binary_pred = (probability >= 0.50).astype(int)

    metrics = {
        "accuracy_at_0_50": float(accuracy_score(y_test, binary_pred)),
        "precision_phishing_at_0_80": float(precision_score(
            y_test[pred == 1], np.ones((pred == 1).sum(), dtype=int), zero_division=0
        )) if (pred == 1).any() else None,
        "phishing_recall_at_0_80": float(((pred == 1) & (y_test.to_numpy() == 1)).sum()
                                         / max(1, (y_test.to_numpy() == 1).sum())),
        "coverage_safe_or_high_risk": float(evaluated.mean()),
        "review_rate": float((~evaluated).mean()),
        "f1_phishing_at_0_50": float(f1_score(y_test, binary_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_test, probability)),
        "confusion_matrix_at_0_50": confusion_matrix(y_test, binary_pred).tolist(),
        "classification_report_at_0_50": classification_report(
            y_test, binary_pred, output_dict=True, zero_division=0
        ),
        "train_rows": int(len(train_idx)),
        "test_rows": int(len(test_idx)),
        "train_hosts": int(groups.iloc[train_idx].nunique()),
        "test_hosts": int(groups.iloc[test_idx].nunique()),
        "hostname_overlap": int(
            set(groups.iloc[train_idx]).intersection(set(groups.iloc[test_idx])).__len__()
        ),
        "split_seed": int(split_seed),
        "source": "UCI PhiUSIIL dataset ID 967" if args.fetch_uci else args.csv,
        "label_mapping": "source 0=phishing, 1=legitimate; application 1=phishing",
        "decision_bands": {"safe_max_phishing_probability": 0.15,
                           "high_risk_min_phishing_probability": 0.80,
                           "otherwise": "REVIEW"},
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    model_dir = os.path.join(BASE, "models")
    os.makedirs(model_dir, exist_ok=True)
    artifact = {
        "model": model,
        "feature_names": FEATURE_NAMES,
        "version": "extratrees-conservative-2.0",
        "thresholds": {"safe_max": 0.15, "high_risk_min": 0.80},
        "metrics": metrics,
    }
    joblib.dump(artifact, os.path.join(model_dir, "phishing_url_model.joblib"))
    with open(os.path.join(model_dir, "training_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)
    print(json.dumps({k: v for k, v in metrics.items()
                      if k != "classification_report_at_0_50"}, indent=2))
    print("Saved model to models/phishing_url_model.joblib")


if __name__ == "__main__":
    main()
