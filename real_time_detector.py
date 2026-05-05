import sys
import os
import time
import shutil
import joblib
import pandas as pd
import shap
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# --- SMART IMPORT SETUP ---
script_path = os.path.abspath(__file__)
script_dir = os.path.dirname(script_path)
project_root = script_dir

if os.path.basename(script_dir) == "src":
    project_root = os.path.dirname(script_dir)
    if script_dir not in sys.path: sys.path.insert(0, script_dir)
else:
    src_path = os.path.join(script_dir, "src")
    if os.path.exists(src_path):
        if src_path not in sys.path: sys.path.insert(0, src_path)

# --- IMPORT FEATURE EXTRACTOR ---
try:
    from feature_extractor import get_pe_header_features
except ImportError:
    print("CRITICAL: 'feature_extractor.py' not found.")
    sys.exit(1)

# --- PATHS ---
QUARANTINE_FOLDER = os.path.join(project_root, 'quarantine')
MODEL_PATH = os.path.join(project_root, 'ransomware_model.pkl')
SCALER_PATH = os.path.join(project_root, 'scaler.pkl')
FEATURES_PATH = os.path.join(project_root, 'features.pkl')

class MalwareDetector:
    def __init__(self, log_callback=None, progress_callback=None):
        self.log_callback = log_callback
        self.progress_callback = progress_callback
        self.processed_files = set()
        self.is_scanning = False
        
        # Load Models
        self.models_loaded = False
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
                self.scaler = joblib.load(SCALER_PATH)
                self.feature_names = joblib.load(FEATURES_PATH)
                self.explainer = shap.TreeExplainer(self.model)
                self.models_loaded = True
            except Exception as e:
                self.log(f"Model Load Error: {e}", "error")
        else:
            self.log(f"Models missing at {MODEL_PATH}", "error")

        if not os.path.exists(QUARANTINE_FOLDER):
            os.makedirs(QUARANTINE_FOLDER)

    def log(self, msg, level="info"):
        if self.log_callback: self.log_callback(msg, level)
        else: print(f"[{level.upper()}] {msg}")

    def scan_file(self, file_path):
        if not self.models_loaded: return
        if "quarantine" in file_path.lower(): return
        if file_path in self.processed_files: return
        
        self.processed_files.add(file_path)
        filename = os.path.basename(file_path)

        try:
            # Check file size (0 byte files cause errors)
            if os.path.getsize(file_path) == 0: return
            
            features = get_pe_header_features(file_path)
            if not features: return
        except Exception: return

        # Predict
        try:
            df = pd.DataFrame([features])
            df_ready = pd.DataFrame(columns=self.feature_names)
            for col in self.feature_names:
                df_ready.at[0, col] = df.at[0, col] if col in df.columns else 0
            df_ready = df_ready.fillna(0)

            X_scaled = self.scaler.transform(df_ready)
            prediction = self.model.predict(X_scaled)[0]
            confidence = self.model.predict_proba(X_scaled)[0][1] * 100

            if prediction == 1:
                self.log(f"THREAT DETECTED: {filename}", "danger")
                self.quarantine_file(file_path)
            else:
                self.log(f"Safe: {filename}", "success")
                
        except Exception as e:
            self.log(f"Scan Error: {e}", "error")

    def quarantine_file(self, file_path):
        filename = os.path.basename(file_path)
        dest = os.path.join(QUARANTINE_FOLDER, filename)
        
        # --- ROBUST RETRY LOGIC (Fixes WinError 32) ---
        max_retries = 3
        for attempt in range(max_retries):
            try:
                # Wait for file handles to release
                time.sleep(0.5) 
                
                if os.path.exists(dest): os.remove(dest)
                shutil.move(file_path, dest)
                self.log(f"Quarantined: {filename}", "danger")
                return # Success!
                
            except PermissionError:
                self.log(f"File locked... retrying ({attempt+1}/{max_retries})", "warning")
                time.sleep(1.0) # Wait longer
            except Exception as e:
                self.log(f"Quarantine Failed: {e}", "error")
                return

    def perform_startup_scan(self, folders):
        """Scans all files in selected folders with time estimation."""
        self.is_scanning = True
        total_files = 0
        scanned_count = 0
        start_time = time.time()

        # 1. Count files first (fast pass)
        self.log("Calculating total files...", "info")
        for folder in folders:
            for root, _, files in os.walk(folder):
                total_files += len([f for f in files if f.lower().endswith(('.exe', '.dll', '.scr'))])
        
        if total_files == 0:
            self.log("No executable files found to scan.", "info")
            if self.progress_callback: self.progress_callback(100, "00:00")
            return

        # 2. Actual Scan
        for folder in folders:
            for root, _, files in os.walk(folder):
                if not self.is_scanning: break
                for file in files:
                    if file.lower().endswith(('.exe', '.dll', '.scr')):
                        self.scan_file(os.path.join(root, file))
                        scanned_count += 1
                        
                        # Calculate Estimate
                        elapsed = time.time() - start_time
                        if scanned_count > 0:
                            avg_time = elapsed / scanned_count
                            remaining = (total_files - scanned_count) * avg_time
                            mins, secs = divmod(int(remaining), 60)
                            time_str = f"{mins:02d}:{secs:02d}"
                        else:
                            time_str = "--:--"

                        percent = (scanned_count / total_files) * 100
                        if self.progress_callback:
                            self.progress_callback(percent, time_str)
                            
        self.log("Startup Scan Complete.", "success")
        self.is_scanning = False

class SecurityEngine:
    def __init__(self, log_callback, progress_callback):
        self.detector = MalwareDetector(log_callback, progress_callback)
        self.observer = Observer()
        self.handler = WatcherHandler(self.detector)
        self.active_folders = []

    def start_monitoring(self, folders):
        self.active_folders = folders
        
        # 1. Start Real-Time Watchdog
        self.observer = Observer() # Re-init
        for folder in folders:
            try:
                self.observer.schedule(self.handler, folder, recursive=True)
                self.detector.log(f"Monitoring: {folder}", "success")
            except Exception as e:
                self.detector.log(f"Could not monitor {folder}: {e}", "error")
        self.observer.start()

        # 2. Run Startup Scan in Background
        scan_thread = threading.Thread(target=self.detector.perform_startup_scan, args=(folders,))
        scan_thread.daemon = True
        scan_thread.start()

    def stop_monitoring(self):
        self.detector.is_scanning = False
        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join()
        self.detector.log("Monitoring Stopped.", "warning")

    def get_quarantine_files(self):
        if not os.path.exists(QUARANTINE_FOLDER): return []
        return os.listdir(QUARANTINE_FOLDER)

    def delete_quarantined(self, filename):
        path = os.path.join(QUARANTINE_FOLDER, filename)
        if os.path.exists(path):
            try:
                os.remove(path)
                return True
            except Exception:
                return False
        return False

class WatcherHandler(FileSystemEventHandler):
    def __init__(self, detector):
        self.detector = detector

    def on_created(self, event):
        if not event.is_directory:
            time.sleep(1)
            self.detector.scan_file(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.detector.scan_file(event.src_path)