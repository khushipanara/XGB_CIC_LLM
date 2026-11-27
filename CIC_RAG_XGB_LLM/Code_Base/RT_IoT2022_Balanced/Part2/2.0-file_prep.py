import pandas as pd

IN = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\integrated_input.csv"

df = pd.read_csv(IN)

print("=== Sanity Checks ===")
print(f"Row count  : {len(df)}  {'OK' if len(df)==500 else 'FAIL'}")
null_count = df.isnull().sum().sum()
print(f"Null values: {null_count}  {'OK' if null_count==0 else 'FAIL'}")

print("\n=== Class Distribution (true_label) ===")
print(df["true_label"].value_counts().to_string())

agree = (df["predicted_label_1"] == df["predicted_label_2"]).sum()
disagree = len(df) - agree
print(f"\n=== Tree Agreement ===")
print(f"Agree   : {agree}  ({agree/len(df)*100:.1f}%)")
print(f"Disagree: {disagree}  ({disagree/len(df)*100:.1f}%)")
