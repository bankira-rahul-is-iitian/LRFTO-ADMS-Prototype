import os
import json
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score
)

DATASET = "ml/rule_dataset.csv"
MODEL_PATH = "ml/gbdt_model.joblib"
OUTPUT_DIR = "results/experiment_archive/experiment_04"

os.makedirs(OUTPUT_DIR, exist_ok=True)

features = ["DT", "TP", "TB", "APAI", "APS"]
names = ["Elephant", "Mice", "Attack"]

data = pd.read_csv(DATASET)
X = data[features]
y = data["label"].astype(int)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.25, random_state=42, stratify=y
)

saved = joblib.load(MODEL_PATH)
model = saved["model"]

pred = model.predict(X_test)

cm = confusion_matrix(y_test, pred, labels=[0, 1, 2])
report = classification_report(
    y_test, pred,
    labels=[0, 1, 2],
    target_names=names,
    zero_division=0,
    output_dict=True
)

accuracy = accuracy_score(y_test, pred)
macro_f1 = f1_score(y_test, pred, average="macro")

attack_tp = cm[2, 2]
attack_fn = cm[2, 0] + cm[2, 1]
attack_fp = cm[0, 2] + cm[1, 2]
legitimate_total = cm[0].sum() + cm[1].sum()

attack_recall = attack_tp / (attack_tp + attack_fn)
attack_fpr = attack_fp / legitimate_total

pd.DataFrame(
    cm,
    index=["Actual_Elephant", "Actual_Mice", "Actual_Attack"],
    columns=["Pred_Elephant", "Pred_Mice", "Pred_Attack"]
).to_csv(f"{OUTPUT_DIR}/confusion_matrix.csv")

pd.DataFrame({
    "actual": y_test.values,
    "predicted": pred
}).to_csv(f"{OUTPUT_DIR}/predictions.csv", index=False)

pd.DataFrame(report).transpose().to_csv(
    f"{OUTPUT_DIR}/classification_report.csv"
)

metrics = {
    "training_samples": len(X_train),
    "testing_samples": len(X_test),
    "accuracy": accuracy,
    "macro_f1": macro_f1,
    "attack_precision": report["Attack"]["precision"],
    "attack_recall": attack_recall,
    "attack_f1": report["Attack"]["f1-score"],
    "attack_false_positive_rate": attack_fpr
}

with open(f"{OUTPUT_DIR}/metrics.json", "w") as f:
    json.dump(metrics, f, indent=4)

print("\n===== EXPERIMENT 04: RESULTS SAVED =====")
for key, value in metrics.items():
    print(f"{key}: {value:.4f}" if isinstance(value, float)
          else f"{key}: {value}")

print("\nSaved files:")
for filename in [
    "confusion_matrix.csv",
    "predictions.csv",
    "classification_report.csv",
    "metrics.json"
]:
    print(f"{OUTPUT_DIR}/{filename}")
