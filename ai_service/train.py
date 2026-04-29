"""
kmerScan — AI Model Training Script
Trains a Logistic Regression classifier on lexical URL features.
Serializes model + scaler via Joblib for production inference.

Usage:
    python ai_service/train.py [--dataset path/to/urls.csv]

Dataset format (CSV):
    url,label
    http://mtn-bonus.top,3
    https://www.google.com,0

Labels:
    0 = SAFE
    1 = LOW risk
    2 = MEDIUM risk
    3 = HIGH risk
"""
import argparse
import os
import sys
import logging
from pathlib import Path

import numpy as np
import joblib
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.model_selection import cross_val_score, StratifiedKFold
from sklearn.metrics import classification_report, confusion_matrix

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))
from ai_service.classifier import extract_features

logging.basicConfig(level=logging.INFO, format="%(levelname)s  %(message)s")
logger = logging.getLogger(__name__)

MODEL_DIR = Path("ai_service/models")

# ── Synthetic Baseline Dataset ────────────────────────────────────────────────
# Balanced examples across 4 risk levels.
# Replace with real labeled data in production.

SYNTHETIC_DATASET = [
    # ── SAFE (0) ──────────────────────────────────────────────────────────────
    ("https://www.mtn.cm/offres-internet", 0),
    ("https://www.orange.cm/particuliers", 0),
    ("https://www.camtel.cm/actualites", 0),
    ("https://www.enam.cm/concours-officiel", 0),
    ("https://google.com/search?q=cameroun", 0),
    ("https://wikipedia.org/wiki/Cameroon", 0),
    ("https://www.bbc.com/afrique", 0),
    ("https://www.journalducameroun.com", 0),
    ("https://www.237actu.com/actualites", 0),
    ("https://www.camer.be/index.php", 0),
    ("https://github.com/cameroon-dev", 0),
    ("https://mail.google.com/mail/u/0/", 0),
    ("https://www.facebook.com/profile", 0),
    ("https://www.linkedin.com/in/user", 0),
    ("https://stackoverflow.com/questions", 0),

    # ── LOW (1) ───────────────────────────────────────────────────────────────
    ("http://cameroun-news.site/article", 1),
    ("http://infos-cm.online/politique", 1),
    ("http://promo-telecom.live/offre", 1),
    ("http://emploi-cameroun.click/offres", 1),
    ("http://actualites237.top/news", 1),
    ("http://recrutement-info.site/postes", 1),
    ("http://data-gratuit.link/info", 1),
    ("http://cameroun.xyz/actualites", 1),
    ("http://offres-emploi.fun/liste", 1),
    ("http://bonus-telecom.icu/details", 1),
    ("http://news-cm.online/breaking", 1),
    ("http://infos-concours.site/details", 1),
    ("http://telecom-cm.live/contact", 1),
    ("http://job-cm.click/candidature", 1),
    ("http://actu-cameroun.top/sport", 1),

    # ── MEDIUM (2) ────────────────────────────────────────────────────────────
    ("http://recrutement-gendarmerie-cm.site/concours-2024", 2),
    ("http://mtn-promo-data.top/inscription", 2),
    ("http://orange-bonus-special.online/formulaire", 2),
    ("http://concours-enam-officiel.xyz/dossier", 2),
    ("http://mobile-money-offre.site/retrait", 2),
    ("http://police-nationale-recrutement.live/candidat", 2),
    ("http://offre-emploi-urgent-cameroun.top/postuler", 2),
    ("http://investissement-cm.online/plan-revenus", 2),
    ("http://concours-enis-2024.site/admission", 2),
    ("http://armée-recrutement.xyz/dossier-inscription", 2),
    ("http://mtn-giga-gratuit.live/code-activation", 2),
    ("http://orange-data-bonus.top/verification", 2),
    ("http://recrutement-police-cameroun.site/2024", 2),
    ("http://emploi-minfopra.online/formulaire", 2),
    ("http://concours-douane-cm.xyz/inscription-officielle", 2),

    # ── HIGH (3) ──────────────────────────────────────────────────────────────
    ("http://mtn-cameroon-bonus-gratuit.top/pin-secret-momo", 3),
    ("http://orange-promo-giga-offre-speciale.xyz/code-mobile-money", 3),
    ("http://concours-gendarmerie-nationale-officiel-cm.top/dossier-2024", 3),
    ("http://recrutement-urgent-armee-cameroun.xyz/candidature-immediate", 3),
    ("http://mobile-money-transfert-code-pin.top/verification-compte", 3),
    ("http://enam-concours-officiel-cameroun-2024.xyz/inscription-dossier", 3),
    ("http://mtn-momo-bonus-retrait-gratuit.live/confirmer-pin", 3),
    ("http://investissement-garanti-200pct-cameroun.top/plan-revenus-quotidiens", 3),
    ("http://doublez-mise-argent-rapide-237.xyz/rejoindre-maintenant", 3),
    ("http://orange-cameroun-verification-compte-suspendu.top/confirmer", 3),
    ("http://recrutement-police-gendarmerie-cm-urgent-2024.site/deposer-dossier", 3),
    ("http://mtn-mobile-money-code-secret-promo.xyz/retrait-instant", 3),
    ("http://concours-enam-gendarmerie-enis-cameroun.top/candidature-2024", 3),
    ("http://presidence-republique-cameroun-officiel.xyz/avis-recrutement", 3),
    ("http://gouvernement-cameroun-minfopra-concours.top/inscription-fonctionnaire", 3),
    ("http://mtn-orange-camtel-promo-data-gratuit.xyz/activer-bonus-mobile", 3),
    ("http://recrutement-universite-de-yaounde-officiel.top/concours-2024-inscription", 3),
    ("http://envoi-argent-gratuit-momo-237.live/transfert-instantane-sans-frais", 3),
]


def build_feature_matrix(dataset: list[tuple[str, int]]) -> tuple[np.ndarray, np.ndarray]:
    """Extract feature vectors from URL dataset."""
    X, y = [], []
    for url, label in dataset:
        try:
            features = extract_features(url)
            X.append(features.to_vector())
            y.append(label)
        except Exception as e:
            logger.warning(f"Feature extraction failed for {url[:50]}: {e}")
    return np.array(X), np.array(y)


def train(dataset_path: str | None = None) -> None:
    """Train and save the classification model."""
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    # Load data
    if dataset_path and os.path.exists(dataset_path):
        import csv
        rows = []
        with open(dataset_path, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                rows.append((row["url"], int(row["label"])))
        logger.info(f"Loaded {len(rows)} samples from {dataset_path}")
    else:
        rows = SYNTHETIC_DATASET
        logger.info(f"Using synthetic dataset: {len(rows)} samples")

    X, y = build_feature_matrix(rows)
    logger.info(f"Feature matrix shape: {X.shape}")
    logger.info(f"Class distribution: {dict(zip(*np.unique(y, return_counts=True)))}")

    # Build pipeline: scaler + logistic regression
    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(
            max_iter=1000,
            class_weight="balanced",   # Handle class imbalance
            solver="lbfgs",
            C=1.0,
            random_state=42,
        )),
    ])

    # Cross-validation
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_scores = cross_val_score(pipeline, X, y, cv=cv, scoring="f1_macro")
    logger.info(f"CV F1 macro: {cv_scores.mean():.3f} ± {cv_scores.std():.3f}")

    # Final fit on all data
    pipeline.fit(X, y)

    # Evaluate on training data (for baseline check)
    y_pred = pipeline.predict(X)
    logger.info("\nTraining set classification report:")
    print(classification_report(y, y_pred, target_names=["SAFE", "LOW", "MEDIUM", "HIGH"]))

    # Save model and scaler separately for inference
    model_path = MODEL_DIR / "classifier.joblib"
    joblib.dump(pipeline.named_steps["clf"], model_path)

    scaler_path = MODEL_DIR / "vectorizer.joblib"
    joblib.dump(pipeline.named_steps["scaler"], scaler_path)

    # Save full pipeline as well (convenient for testing)
    joblib.dump(pipeline, MODEL_DIR / "pipeline.joblib")

    logger.info(f"\n✓ Model saved: {model_path}")
    logger.info(f"✓ Scaler saved: {scaler_path}")
    logger.info(f"✓ Pipeline saved: {MODEL_DIR / 'pipeline.joblib'}")

    # Quick sanity test
    test_cases = [
        ("https://www.google.com", 0),
        ("http://mtn-bonus-gratuit.top/momo-pin", 3),
    ]
    logger.info("\nSanity checks:")
    for url, expected in test_cases:
        feats = extract_features(url)
        vec = np.array(feats.to_vector()).reshape(1, -1)
        pred = int(pipeline.predict(vec)[0])
        proba = pipeline.predict_proba(vec)[0]
        status = "✓" if pred == expected else "✗"
        logger.info(f"  {status} {url[:50]:<50} → pred={pred} expected={expected} conf={max(proba):.2f}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train kmerScan URL classifier")
    parser.add_argument("--dataset", type=str, default=None,
                        help="Path to labeled CSV dataset (url,label)")
    args = parser.parse_args()
    train(args.dataset)
