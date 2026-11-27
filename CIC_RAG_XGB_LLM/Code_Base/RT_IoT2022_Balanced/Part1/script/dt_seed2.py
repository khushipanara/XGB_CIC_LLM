import pandas as pd
import numpy as np
import pickle
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import classification_report

df = pd.read_csv(r"D:\KP_IDS-LLM\Dataset_RTiot\RT_IOT2022_balanced.csv")

X_all = df.drop(columns=["Attack_type", "Attack_category"])
y_all = df["Attack_category"]

X_test = pd.read_csv(
    r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\X_test.csv",
    index_col=0
)
y_test = pd.read_csv(
    r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\y_test.csv",
    index_col=0
).squeeze()

train_idx = X_all.index.difference(X_test.index)
X_train = X_all.loc[train_idx]
y_train = y_all.loc[train_idx]

dt = DecisionTreeClassifier(random_state=2, class_weight="balanced")
dt.fit(X_train, y_train)

y_pred = dt.predict(X_test)
print("=== dt_seed2 Classification Report ===")
print(classification_report(y_test, y_pred))

importances = pd.Series(dt.feature_importances_, index=X_all.columns)
print("Top 20 Feature Importances:")
print(importances.nlargest(20).to_string())

with open(r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\models\dt_seed2.pkl", "wb") as f:
    pickle.dump(dt, f)

print("\nSaved: dt_seed2.pkl")
