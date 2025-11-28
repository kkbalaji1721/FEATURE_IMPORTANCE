
# Feature Importance in Host Telemetry for Threat Classification
### Using Sysmon Logs, Logistic Regression, SHAP, and LIME
## Introduction
This document explains how to use host telemetry—specifically Sysmon logs—to classify threats
and understand which system events contribute most to detection. We use Logistic Regression as
the machine learning model and SHAP and LIME as explainability tools.
## What is Host Telemetry?
Host telemetry refers to system-level data collected from endpoints. Sysmon logs include process
creations, network connections, registry modifications, and more. These logs are powerful signals
for detecting malicious behavior.
## Steps Followed
### 1. Data Collection
- Sysmon is configured to collect detailed logs of system activity.
- Logs are exported from Windows Event Viewer or using tools like `wevtutil`.
### 2. Preprocessing
- Logs are cleaned, parsed, transformed into a structured table.
- Features such as process name, parent process, registry paths, hashes, and connection details
are extracted.
- Categorical columns are encoded and numeric columns are scaled.
### 3. Model: Logistic Regression
- A simple, fast, and interpretable linear model.
- It estimates probabilities of whether a log event is benign or malicious.
- Model coefficients represent feature importance.
## Feature Importance
### Logistic Regression Coefficients
- Positive coefficients ® increase likelihood of malicious activity
- Negative coefficients ® reduce likelihood
- Helps identify suspicious processes or rare event patterns.
## SHAP Explainability
SHAP (SHapley Additive exPlanations):
- Based on cooperative game theory
- Provides **global** and **local** explanations
- Shows how each feature contributes to a single prediction
- SHAP summary plot visualizes the overall impact of all features.
## LIME Explainability
LIME (Local Interpretable Model-Agnostic Explanations):
- Perturbs data around one sample
- Trains a mini surrogate model
- Highlights the top contributing features for individual predictions
- Great for understanding specific anomalous events.
## Why Explainability Matters
- Helps SOC analysts validate alerts
- Avoids black-box predictions
- Enhances trust in ML-based threat detection
- Identifies noisy or irrelevant features for model improvement
## Conclusion
Combining Sysmon logs, Logistic Regression, SHAP, and LIME provides a powerful, explainable
framework for host-based threat classification. Analysts can build accurate models while clearly
understanding why each event is labeled as malicious or safe.
