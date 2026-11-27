import pandas as pd

RT1 = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\processed\rt_1_500.csv"
RT2 = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\processed\rt_2_500.csv"

df1 = pd.read_csv(RT1)
df2 = pd.read_csv(RT2)

print("=== File Check Report ===\n")

# Row counts
ok_rows = len(df1) == 500 and len(df2) == 500
print(f"rt_1_500.csv rows : {len(df1)}  {'OK' if len(df1)==500 else 'FAIL'}")
print(f"rt_2_500.csv rows : {len(df2)}  {'OK' if len(df2)==500 else 'FAIL'}")

# sample_index match
idx_match = (df1["sample_index"].values == df2["sample_index"].values).all()
print(f"\nsample_index identical : {'YES' if idx_match else 'NO'}")
if not idx_match:
    mismatches = (df1["sample_index"] != df2["sample_index"]).sum()
    print(f"  Mismatching positions : {mismatches}")

# true_label match
label_match = (df1["true_label"].values == df2["true_label"].values).all()
print(f"true_label identical   : {'YES' if label_match else 'NO'}")
if not label_match:
    mismatches = (df1["true_label"] != df2["true_label"]).sum()
    print(f"  Mismatching positions : {mismatches}")

print("\n=== Summary ===")
all_ok = ok_rows and idx_match and label_match
print(f"All checks passed: {'YES' if all_ok else 'NO — see details above'}")
