"""
ML Model Training Module
Trains a Random Forest classifier to detect phishing URLs
"""

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from sklearn.pipeline import Pipeline
import logging

logger = logging.getLogger(__name__)

FEATURE_NAMES = [
    "url_length",
    "has_at_symbol",
    "has_double_slash",
    "num_subdomains",
    "domain_age_days",
    "has_https",
    "redirect_count",
    "has_ip_address",
    "url_entropy",
    "num_dots",
    "has_hyphen",
    "has_suspicious_tld",
    "num_digits",
    "path_length",
    "has_port"
]


def extract_features_from_dict(feature_dict: dict) -> list:
    """Convert feature dictionary to ordered list for model input"""
    return [feature_dict[f] for f in FEATURE_NAMES]


def calculate_entropy(text: str) -> float:
    """Calculate Shannon entropy of a string"""
    if not text:
        return 0.0
    prob = [text.count(c) / len(text) for c in set(text)]
    entropy = -sum(p * np.log2(p) for p in prob if p > 0)
    return round(entropy, 4)


def generate_synthetic_dataset(n_samples: int = 5000) -> pd.DataFrame:
    """
    Generate a realistic synthetic dataset for phishing URL classification.
    Labels: 0 = safe, 1 = suspicious, 2 = phishing
    """
    np.random.seed(42)
    records = []

    # ── Safe URLs (label = 0) ───────────────────────────────────────────────
    n_safe = n_samples // 3
    for _ in range(n_safe):
        url_len   = np.random.randint(15, 60)
        entropy   = np.random.uniform(3.0, 4.5)
        records.append({
            "url_length":        url_len,
            "has_at_symbol":     0,
            "has_double_slash":  0,
            "num_subdomains":    np.random.randint(0, 2),
            "domain_age_days":   np.random.randint(365, 5000),
            "has_https":         1,
            "redirect_count":    np.random.randint(0, 2),
            "has_ip_address":    0,
            "url_entropy":       entropy,
            "num_dots":          np.random.randint(1, 3),
            "has_hyphen":        np.random.randint(0, 1),
            "has_suspicious_tld":0,
            "num_digits":        np.random.randint(0, 4),
            "path_length":       np.random.randint(0, 40),
            "has_port":          0,
            "label":             0
        })

    # ── Suspicious URLs (label = 1) ─────────────────────────────────────────
    n_suspicious = n_samples // 3
    for _ in range(n_suspicious):
        url_len   = np.random.randint(40, 100)
        entropy   = np.random.uniform(3.5, 5.0)
        records.append({
            "url_length":        url_len,
            "has_at_symbol":     np.random.randint(0, 1),
            "has_double_slash":  np.random.randint(0, 1),
            "num_subdomains":    np.random.randint(2, 5),
            "domain_age_days":   np.random.randint(30, 400),
            "has_https":         np.random.randint(0, 2),
            "redirect_count":    np.random.randint(1, 5),
            "has_ip_address":    np.random.randint(0, 1),
            "url_entropy":       entropy,
            "num_dots":          np.random.randint(2, 6),
            "has_hyphen":        np.random.randint(0, 2),
            "has_suspicious_tld":np.random.randint(0, 1),
            "num_digits":        np.random.randint(2, 8),
            "path_length":       np.random.randint(20, 80),
            "has_port":          np.random.randint(0, 1),
            "label":             1
        })

    # ── Phishing URLs (label = 2) ───────────────────────────────────────────
    n_phishing = n_samples - n_safe - n_suspicious
    for _ in range(n_phishing):
        url_len   = np.random.randint(70, 200)
        entropy   = np.random.uniform(4.5, 6.0)
        records.append({
            "url_length":        url_len,
            "has_at_symbol":     np.random.randint(0, 2),
            "has_double_slash":  np.random.randint(0, 2),
            "num_subdomains":    np.random.randint(3, 8),
            "domain_age_days":   np.random.randint(0, 60),
            "has_https":         np.random.randint(0, 2),
            "redirect_count":    np.random.randint(3, 10),
            "has_ip_address":    np.random.randint(0, 2),
            "url_entropy":       entropy,
            "num_dots":          np.random.randint(4, 10),
            "has_hyphen":        np.random.randint(1, 4),
            "has_suspicious_tld":np.random.randint(0, 2),
            "num_digits":        np.random.randint(5, 15),
            "path_length":       np.random.randint(50, 150),
            "has_port":          np.random.randint(0, 2),
            "label":             2
        })

    df = pd.DataFrame(records)
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)  # shuffle
    return df


def train_model():
    """Train the phishing detection model and return (model, scaler)"""
    logger.info("Generating training dataset...")
    df = generate_synthetic_dataset(6000)

    # Save dataset for reference
    df.to_csv("dataset.csv", index=False)
    logger.info(f"Dataset saved: {len(df)} samples | "
                f"safe={sum(df['label']==0)}, "
                f"suspicious={sum(df['label']==1)}, "
                f"phishing={sum(df['label']==2)}")

    X = df[FEATURE_NAMES].values
    y = df["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Scale features
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s  = scaler.transform(X_test)

    # Train a Random Forest classifier
    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=12,
        min_samples_split=5,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced"
    )
    clf.fit(X_train_s, y_train)

    # Evaluate
    y_pred = clf.predict(X_test_s)
    acc    = accuracy_score(y_test, y_pred)
    logger.info(f"Model accuracy: {acc:.4f}")
    logger.info("\n" + classification_report(y_test, y_pred,
                target_names=["safe", "suspicious", "phishing"]))

    return clf, scaler


if __name__ == "__main__":
    import joblib
    logging.basicConfig(level=logging.INFO)
    model, scaler = train_model()
    joblib.dump(model,  "phishing_model.pkl")
    joblib.dump(scaler, "scaler.pkl")
    print("Training complete. Model and scaler saved.")
