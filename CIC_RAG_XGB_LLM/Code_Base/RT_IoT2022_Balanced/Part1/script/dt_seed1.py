import pandas as pd
import numpy as np
import pickle
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import classification_report

df = pd.read_csv(r"D:\KP_IDS-LLM\Dataset_RTiot\RT_IOT2022_balanced.csv")

X = df.drop(columns=["Attack_type", "Attack_category"])
y = df["Attack_category"]

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=17
)

dt = DecisionTreeClassifier(random_state=17, class_weight="balanced")
dt.fit(X_train, y_train)

y_pred = dt.predict(X_test)
print("=== dt_seed1 Classification Report ===")
print(classification_report(y_test, y_pred))

importances = pd.Series(dt.feature_importances_, index=X.columns)
print("Top 20 Feature Importances:")
print(importances.nlargest(20).to_string())

with open(r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\dt_seed1.pkl", "wb") as f:
    pickle.dump(dt, f)

X_test.to_csv(r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\X_test.csv", index=True)
y_test.to_csv(r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\y_test.csv", index=True)

print("\nSaved: dt_seed1.pkl, X_test.csv, y_test.csv")
