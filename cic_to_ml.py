"""
CICFlowMeter → ML Prediction Pipeline

Continuously reads CICFlowMeter output (cicflows.csv), applies the trained
Random Forest model with MinMaxScaler, and writes predictions to
cic_with_predictions.csv for the Ryu controller to consume.

Usage:
    python3 cic_to_ml.py

Prerequisites:
    - random_forest_model.pkl (trained model from notebook)
    - scaler.pkl (fitted MinMaxScaler from notebook)
    - CICFlowMeter running and writing to cicflows.csv
"""

import pandas as pd
import numpy as np
import joblib
import pickle
import time
import os
import sys
import warnings

warnings.filterwarnings("ignore")

# ---- Configuration ----
CIC_INPUT = "cicflows.csv"
PREDICTION_OUTPUT = "cic_with_predictions.csv"
MODEL_FILE = "random_forest_model.pkl"
SCALER_FILE = "scaler.pkl"
POLL_INTERVAL = 2  # seconds between prediction cycles
LABEL_MAP = {0: "Benign", 1: "LDAP", 2: "MSSQL", 3: "NetBIOS", 4: "Syn", 5: "UDP", 6: "UDPLag"}


def load_model(model_path):
    """Load the trained ML model."""
    try:
        with open(model_path, "rb") as f:
            model = pickle.load(f)
        print(f"[+] Model loaded: {model_path}")
        return model
    except FileNotFoundError:
        # Try joblib format
        model = joblib.load(model_path)
        print(f"[+] Model loaded (joblib): {model_path}")
        return model


def load_scaler(scaler_path):
    """Load the fitted MinMaxScaler."""
    try:
        with open(scaler_path, "rb") as f:
            scaler = pickle.load(f)
        print(f"[+] Scaler loaded: {scaler_path}")
        return scaler
    except FileNotFoundError:
        scaler = joblib.load(scaler_path)
        print(f"[+] Scaler loaded (joblib): {scaler_path}")
        return scaler


def preprocess_features(df, feature_columns):
    """
    Select and clean the 32 features used for classification.
    Handles missing values and infinities.
    """
    # Select only numeric feature columns
    X = df[feature_columns].copy()

    # Replace infinities and NaN with 0
    X.replace([np.inf, -np.inf], 0, inplace=True)
    X.fillna(0, inplace=True)

    return X


def main():
    print("=" * 60)
    print("  CICFlowMeter → ML Prediction Pipeline")
    print("=" * 60)

    # Load model and scaler
    if not os.path.exists(MODEL_FILE):
        print(f"[!] Model file not found: {MODEL_FILE}")
        print("    Export from notebook: pickle.dump(rf_model, open('random_forest_model.pkl','wb'))")
        sys.exit(1)

    if not os.path.exists(SCALER_FILE):
        print(f"[!] Scaler file not found: {SCALER_FILE}")
        print("    Export from notebook: pickle.dump(scaler, open('scaler.pkl','wb'))")
        sys.exit(1)

    model = load_model(MODEL_FILE)
    scaler = load_scaler(SCALER_FILE)

    # Get expected feature columns from scaler
    n_features = scaler.n_features_in_
    print(f"[+] Model expects {n_features} features")
    print(f"[+] Polling {CIC_INPUT} every {POLL_INTERVAL}s...")
    print("-" * 60)

    last_modified = 0
    cycle = 0

    while True:
        time.sleep(POLL_INTERVAL)

        if not os.path.exists(CIC_INPUT):
            continue

        # Skip if file hasn't been modified
        current_modified = os.path.getmtime(CIC_INPUT)
        if current_modified == last_modified:
            continue
        last_modified = current_modified

        try:
            df = pd.read_csv(CIC_INPUT)
        except Exception as e:
            print(f"[!] Error reading CSV: {e}")
            continue

        if len(df) == 0:
            continue

        cycle += 1

        # Identify feature columns (exclude metadata: IP, Port, Label, etc.)
        metadata_cols = [
            "Flow ID", "Source IP", "Src IP",
            "Destination IP", "Dst IP",
            "Source Port", "Src Port",
            "Destination Port", "Dst Port",
            "Protocol", "Timestamp", "Label"
        ]
        feature_cols = [c for c in df.columns if c not in metadata_cols and df[c].dtype in ['float64', 'int64', 'float32', 'int32']]

        # Use the first n_features numeric columns
        feature_cols = feature_cols[:n_features]

        if len(feature_cols) < n_features:
            print(f"[!] Expected {n_features} features, got {len(feature_cols)}")
            continue

        # Preprocess
        X = preprocess_features(df, feature_cols)

        # Scale
        X_scaled = scaler.transform(X)

        # Predict
        predictions = model.predict(X_scaled)

        # Add predictions to dataframe
        df["prediction"] = predictions
        df["prediction_label"] = [LABEL_MAP.get(p, "Unknown") for p in predictions]

        # Write output
        df.to_csv(PREDICTION_OUTPUT, index=False)

        # Report
        n_attacks = (predictions != 0).sum()
        n_benign = (predictions == 0).sum()
        print(
            f"[Cycle {cycle}] Flows: {len(df)} | "
            f"Benign: {n_benign} | Attacks: {n_attacks}"
        )

        if n_attacks > 0:
            attack_types = pd.Series(predictions[predictions != 0]).map(LABEL_MAP)
            print(f"  Attack types: {dict(attack_types.value_counts())}")


if __name__ == "__main__":
    main()
