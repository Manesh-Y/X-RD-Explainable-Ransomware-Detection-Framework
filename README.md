# 🛡️ X-RD: Explainable Ransomware Detection Framework

> **An AI-powered endpoint security system using Static Analysis, Gradient Boosted Trees (XGBoost), and Explainable AI (SHAP) to proactively detect and quarantine zero-day ransomware.**

![Python](https://img.shields.io/badge/Python-3.x-blue?style=for-the-badge&logo=python&logoColor=white)
![XGBoost](https://img.shields.io/badge/XGBoost-Machine_Learning-orange?style=for-the-badge)
![CustomTkinter](https://img.shields.io/badge/UI-CustomTkinter-brightgreen?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Complete-success?style=for-the-badge)

## 📖 Project Overview
Traditional signature-based antiviruses fail to catch new, zero-day ransomware. While modern AI models can catch these threats, they suffer from the **"Black Box" problem**—they block files without explaining *why*, hindering user trust and security auditing.

**X-RD (eXtended Ransomware Detection)** solves this. It is a real-time, desktop-based security framework that uses Machine Learning to analyze the structural DNA of executable files. It intercepts threats *before* they execute, quarantines them instantly, and uses **SHAP (Explainable AI)** to generate a human-readable report explaining exactly which features triggered the alarm.

## ✨ Key Features
* **Proactive Static Analysis:** Uses `pefile` to safely rip open PE headers and extract 30+ structural features (like code entropy and imports) without risking execution.
* **High-Fidelity AI Core:** Powered by an XGBoost model optimized for tabular data, achieving state-of-the-art speed and accuracy.
* **Explainable AI (XAI):** Integrates SHAP to provide transparent reasoning for every blocked file (e.g., "Blocked due to abnormally high section entropy").
* **24/7 Real-Time Shield:** Uses Python's `watchdog` to silently monitor target directories and instantly intercept new downloads.
* **Automated Quarantine:** Safely moves malicious files to an isolated vault using robust OS-level retry logic.
* **Professional Dashboard:** Features a responsive, dark-mode GUI built with `CustomTkinter` for log viewing and quarantine management.

## 📊 Performance Metrics (IEEE Standard)
The XGBoost classifier was trained on a balanced dataset of ~3,000 benign and malicious executable files. Evaluated on an unseen test set (N=434):

* **Accuracy:** 98.39%
* **Precision:** 0.985
* **Recall:** 0.985
* **F1-Score:** 0.985
* **False Positives:** 5 (Low alert fatigue)
* **False Negatives:** 2 (High system resilience)

## 🛠️ Technology Stack
* **Language:** Python 3.x
* **Machine Learning:** `xgboost`, `scikit-learn`, `pandas`, `numpy`
* **Explainable AI:** `shap`
* **File System & Analysis:** `pefile`, `watchdog`, `shutil`
* **User Interface:** `customtkinter`

## 📂 Project Directory Structure
To run this project, your repository must follow this exact structure:
```text
XRD_PRO/
├── data/
│   ├── processed/
│   │   └── features.csv          # Generated dataset (after running extraction)
│   └── raw/
│       ├── benign/               # Place safe .exe / .dll files here
│       └── ransomware/           # Place renamed malicious .exe files here
├── models/                       # Auto-generated after training
│   ├── ransomware_model.pkl      
│   ├── scaler.pkl                
│   └── features.pkl              
├── quarantine/                   # Auto-created vault for neutralized threats
├── src/
│   ├── feature_extractor.py      # Extracts PE headers into CSV
│   ├── real_time_detector.py     # Watchdog backend + SHAP explainer
│   └── app_ui_interactive.py     # CustomTkinter GUI Dashboard
├── train_model.py                # Trains and evaluates XGBoost
└── requirements.txt              # Project dependencies
