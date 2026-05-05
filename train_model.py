import pandas as pd
import numpy as np
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from sklearn.preprocessing import StandardScaler
import joblib
import os

# --- CONFIGURATION ---
# CRITICAL FIX: Used r'' for raw string to fix unicode error
DATASET_PATH = r"C:\Users\Manesh\Desktop\New folder\XRD_pro\data\processed\features.csv"
MODEL_PATH = "ransomware_model.pkl"
SCALER_PATH = "scaler.pkl"
FEATURES_PATH = "features.pkl"

def train_and_save_model():
    print("--- Starting Model Training ---")
    
    # 1. Load Data
    if not os.path.exists(DATASET_PATH):
        print(f"ERROR: Dataset not found at {DATASET_PATH}")
        return

    try:
        df = pd.read_csv(DATASET_PATH)
        print(f"Dataset loaded. Rows: {df.shape[0]}, Cols: {df.shape[1]}")
    except Exception as e:
        print(f"ERROR loading CSV: {e}")
        return

    # 2. Define Target and ID columns to drop
    drop_cols = [
        'md5', 'sha1', 'file_extension', 'Category', 'Family', 
        'Class', 'name', 'hash', 'label' 
    ]
    
    existing_drop_cols = [c for c in drop_cols if c in df.columns]
    
    # Target variable check
    if 'Class' not in df.columns:
        print("ERROR: Column 'Class' not found in dataset.")
        print(f"Available columns: {list(df.columns)}")
        print("Did you run the NEW feature_extractor.py provided?")
        return

    y = df['Class']
    
    # 3. Create Feature Matrix X
    X = df.drop(columns=existing_drop_cols + ['Class'], errors='ignore')
    
    print("\n--- Cleaning Data ---")
    X = X.apply(pd.to_numeric, errors='coerce')
    X = X.fillna(0)
    
    print(f"Features remaining: {X.shape[1]}")
    if X.shape[1] == 0:
        print("CRITICAL ERROR: No feature columns left!")
        return

    feature_names = list(X.columns)
    joblib.dump(feature_names, FEATURES_PATH)
    print(f"Feature list saved to {FEATURES_PATH}")

    # 4. Split Data
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # 5. Scale Data
    print("Scaling features...")
    scaler = StandardScaler()
    try:
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)
    except ValueError as e:
        print(f"SCALING ERROR: {e}")
        return

    # 6. Train XGBoost
    print("Training XGBoost Classifier...")
    model = xgb.XGBClassifier(
        n_estimators=100,
        max_depth=5,
        learning_rate=0.1,
        use_label_encoder=False,
        eval_metric='logloss'
    )
    model.fit(X_train_scaled, y_train)

    # 7. Evaluate
    y_pred = model.predict(X_test_scaled)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nModel Accuracy: {acc * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))

    # 8. Save Artifacts
    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)
    print(f"\nSUCCESS! Model saved to {MODEL_PATH}")
    print(f"Scaler saved to {SCALER_PATH}")

if __name__ == "__main__":
    train_and_save_model()