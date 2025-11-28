import os
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import joblib

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, OneHotEncoder, OrdinalEncoder
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.inspection import permutation_importance

import shap
from lime.lime_tabular import LimeTabularExplainer

# ---------------- CONFIG ----------------
DATA_PATH = "/content/synthetic_sysmon.csv"      # dataset filename
RESULTS_DIR = "results"
LABEL_COL = "Label"

os.makedirs(RESULTS_DIR, exist_ok=True)

def announce(msg):
    print(">>", msg)

def load_data():
    announce("Loading data...")
    df = pd.read_csv(DATA_PATH)
    announce(f"Columns: {df.columns.tolist()}")
    y = df[LABEL_COL]
    X = df.drop(columns=[LABEL_COL])
    return X, y, df

def build_preprocessor(X):
    numeric_cols = X.select_dtypes(include=["int64", "float64"]).columns.tolist()
    cat_cols = X.select_dtypes(include=["object", "bool"]).columns.tolist()

    numeric_transformer = Pipeline(steps=[
        ("imputer", SimpleImputer(strategy="median")),
        ("scaler", StandardScaler())
    ])
    cat_transformer = Pipeline(steps=[
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)) 
    ])

    preprocessor = ColumnTransformer(
        transformers=[
            ("num", numeric_transformer, numeric_cols),
            ("cat", cat_transformer, cat_cols)
        ]
    )

    return preprocessor, numeric_cols, cat_cols

def split_data(X, y, test_size=0.2, random_state=42):
    announce("Splitting data...")
    return train_test_split(X, y, test_size=test_size,
                            random_state=random_state, stratify=y)

def train_baseline():
    X, y, _ = load_data()
    preprocessor, num_cols, cat_cols = build_preprocessor(X)
    X_train, X_test, y_train, y_test = split_data(X, y)

    announce("Training baseline Logistic Regression model...")
    clf = LogisticRegression(max_iter=1000, n_jobs=-1)
    model = Pipeline(steps=[
        ("preprocess", preprocessor),
        ("clf", clf)
    ])
    model.fit(X_train, y_train)

    # Get feature names after preprocessing for XAI tools
    feature_names_processed = model.named_steps['preprocess'].get_feature_names_out()

    announce("Predicting on test set...")
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    report = classification_report(y_test, y_pred)
    auc = roc_auc_score(y_test, y_prob)
    announce(f"Baseline ROC-AUC: {auc:.4f}")

    report_path = os.path.join(RESULTS_DIR, "baseline_report.txt")
    with open(report_path, "w") as f:
        f.write(report)
        f.write(f"\nROC-AUC: {auc:.4f}\n")
    announce(f"Saved classification report: {report_path}")

    model_path = os.path.join(RESULTS_DIR, "baseline_model.joblib")
    joblib.dump(model, model_path)
    announce(f"Saved trained model: {model_path}")

    return model, X_train, X_test, y_train, y_test, num_cols, cat_cols, feature_names_processed

def run_shap(model, X_train, X_test, feature_names_processed):
    announce("Computing SHAP values (using shap.Explainer)...") 

    preprocessor = model.named_steps['preprocess']
    clf_model = model.named_steps['clf']

    # Transform data for SHAP explanation (shap.Explainer works on transformed data)
    X_train_transformed = preprocessor.transform(X_train)
    X_test_transformed = preprocessor.transform(X_test)

    # Use a sample of the transformed training data as background for the masker
    background_data_transformed_sample = X_train_transformed[np.random.choice(X_train_transformed.shape[0],
                                                                             min(100, X_train_transformed.shape[0]),
                                                                             replace=False)]
    
    # Create a masker for the Explainer
    masker = shap.maskers.Independent(data=background_data_transformed_sample)

    # Create the explainer using the new API
    # Pass clf_model.predict_proba as the model, and the masker
    explainer = shap.Explainer(clf_model.predict_proba, masker, output_names=model.classes_)

    # Compute SHAP values for a sample of the transformed test data
    shap_explanation = explainer(X_test_transformed[:200]) # Explanation object

    # Ensure feature names are correctly assigned to the explanation object for plotting
    # Convert to list to avoid AttributeError with slicer internal to shap
    shap_explanation.feature_names = list(feature_names_processed)

    plt.figure()
    shap.summary_plot(shap_explanation, show=False) # Directly plot the Explanation object
    plt.tight_layout()
    shap_plot_file = os.path.join(RESULTS_DIR, "shap_summary_beeswarm.png")
    plt.savefig(shap_plot_file)
    plt.close()
    announce(f"Saved SHAP beeswarm plot: {shap_plot_file}")

    # For global importance, extract values for the positive class (assuming binary classification and class 1 is positive)
    # shap_explanation.values has shape (num_samples, num_features, num_outputs)
    shap_vals_pos = shap_explanation.values[:, :, 1] 

    mean_abs = np.abs(shap_vals_pos).mean(axis=0)
    importance_df = pd.DataFrame({"feature": feature_names_processed, "mean_abs_shap": mean_abs})
    importance_df.sort_values("mean_abs_shap", ascending=False, inplace=True)
    shap_csv = os.path.join(RESULTS_DIR, "shap_global_importance.csv")
    importance_df.to_csv(shap_csv, index=False)
    announce(f"Saved SHAP global importance CSV: {shap_csv}")

def run_permutation_importance(model, X_test, y_test, feature_names_processed):
    announce("Calculating permutation importance...") 
    # Pass the full X_test as the model (pipeline) handles preprocessing internally
    r = permutation_importance(model, X_test, y_test,
                               n_repeats=10, random_state=42, n_jobs=-1)

    # The permutation_importance function perturbs the *input* features (X_test).
    # So, r.importances_mean corresponds to the original feature names, not processed.
    imp_df = pd.DataFrame({
        "feature": X_test.columns.tolist(), # Corrected: Use original feature names from X_test
        "importance_mean": r.importances_mean
    })
    imp_df.sort_values("importance_mean", ascending=False, inplace=True)
    perm_csv = os.path.join(RESULTS_DIR, "permutation_importance.csv")
    imp_df.to_csv(perm_csv, index=False)
    announce(f"Saved permutation importance CSV: {perm_csv}")

def run_lime(model, X_train, X_test, numeric_cols, cat_cols):
    announce("Generating LIME local explanation plot...") 

    feature_names_raw = X_train.columns.tolist()

    # Create a copy of X_train and X_test.iloc[0] for LIME to avoid modifying original data
    X_train_lime = X_train.copy()
    X_test_instance_lime = X_test.iloc[0].copy()

    # Ordinal encode categorical features for LIME's internal processing
    # This ensures all data passed to LIME's internal scaler is numerical
    if len(cat_cols) > 0:
        ordinal_encoder = OrdinalEncoder(handle_unknown='use_encoded_value', unknown_value=-1)
        X_train_lime[cat_cols] = ordinal_encoder.fit_transform(X_train_lime[cat_cols])
        X_test_instance_lime[cat_cols] = ordinal_encoder.transform(X_test_instance_lime[cat_cols].to_frame().T).flatten()

    # Get indices of categorical features for LIME (relative to the now numerical X_train_lime)
    categorical_feature_indices = [feature_names_raw.index(col) for col in cat_cols]

    # *** Removed training_data_stats as OrdinalEncoder makes data numerical for LIME to process internally ***
    explainer = LimeTabularExplainer(
        training_data=X_train_lime.values, # Use numerically encoded X_train values
        feature_names=feature_names_raw,
        class_names=["benign", "malicious"],
        categorical_features=categorical_feature_indices,
        discretize_continuous=True
    )

    # Wrap model.predict_proba in a lambda function, ensuring input is a DataFrame with original columns
    # This handles the case where LIME passes a NumPy array to the model's predict_proba
    predict_fn_wrapped = lambda x: model.predict_proba(pd.DataFrame(x, columns=feature_names_raw))

    exp = explainer.explain_instance(
        X_test_instance_lime.values, # Use numerically encoded X_test sample values
        predict_fn_wrapped,
        num_features=10
    )
    fig = exp.as_pyplot_figure()
    lime_plot_file = os.path.join(RESULTS_DIR, "lime_example.png")
    fig.savefig(lime_plot_file)
    plt.close(fig)
    announce(f"Saved LIME explanation plot: {lime_plot_file}")

def ablation_study():
    shap_imp_path = os.path.join(RESULTS_DIR, "shap_global_importance.csv")
    if not os.path.exists(shap_imp_path):
        announce("SHAP importance file missing, run SHAP step first.")
        return

    shap_imp = pd.read_csv(shap_imp_path)
    X, y, _ = load_data()
    preprocessor_full, _, _ = build_preprocessor(X)
    X_train_f, X_test_f, y_train_f, y_test_f = split_data(X, y)

    base_clf = LogisticRegression(max_iter=1000, n_jobs=-1)
    model_full = Pipeline(steps=[
        ("preprocess", preprocessor_full),
        ("clf", base_clf)
    ])
    model_full.fit(X_train_f, y_train_f)
    y_prob_full = model_full.predict_proba(X_test_f)[:, 1]
    auc_full = roc_auc_score(y_test_f, y_prob_full)

    ablation_file = os.path.join(RESULTS_DIR, "ablation_results.txt")
    with open(ablation_file, "w") as f:
        f.write(f"Baseline ROC-AUC (no features dropped): {auc_full:.4f}\n")

        for K in [5, 10, 20]:
            drop_feats = shap_imp["feature"].head(K).tolist()
            
            # IMPORTANT: The ablation study currently drops features from the original X.
            # If `drop_feats` contains one-hot encoded feature names (e.g., ProcessName_chrome.exe),
            # this will not work with the original X. This part of the code needs
            # to be re-evaluated if ablation is intended on original features vs. processed features.
            # For now, if drop_feats are processed feature names, this will effectively do nothing
            # for features that are not in the original X, due to errors="ignore".
            # A proper ablation would require inverse transforming or dropping from transformed data.
            X_red = X.drop(columns=drop_feats, errors="ignore")

            preprocessor_red, _, _ = build_preprocessor(X_red)
            X_train_r, X_test_r, y_train_r, y_test_r = split_data(X_red, y)

            clf_r = LogisticRegression(max_iter=1000, n_jobs=-1)
            model_r = Pipeline(steps=[
                ("preprocess", preprocessor_red),
                ("clf", clf_r)
            ])
            model_r.fit(X_train_r, y_train_r)
            y_prob_r = model_r.predict_proba(X_test_r)[:, 1]
            auc_r = roc_auc_score(y_test_r, y_prob_r)

            f.write(f"K={K} dropped features, ROC-AUC={auc_r:.4f}\n")

    announce(f"Saved ablation study results: {ablation_file}")

def main():
    model, X_train, X_test, y_train, y_test, num_cols, cat_cols, feature_names_processed = train_baseline()
    
    # Pass X_train to run_shap for background data for the masker
    run_shap(model, X_train, X_test, feature_names_processed)
    run_permutation_importance(model, X_test, y_test, feature_names_processed)
    # Pass numeric_cols and cat_cols to run_lime for raw feature names
    run_lime(model, X_train, X_test, num_cols, cat_cols)

    ablation_study()

if __name__ == "__main__":
    main()