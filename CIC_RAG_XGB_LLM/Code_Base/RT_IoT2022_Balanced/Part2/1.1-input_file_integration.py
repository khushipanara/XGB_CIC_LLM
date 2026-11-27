import pandas as pd

RT1 = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\processed\rt_1_500.csv"
RT2 = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part1\processed\rt_2_500.csv"
OUT = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\integrated_input.csv"

df1 = pd.read_csv(RT1)
df2 = pd.read_csv(RT2)

merged = df1.merge(
    df2[["sample_index", "predicted_label", "confidence", "path"]],
    on="sample_index",
    suffixes=("_1", "_2")
)

merged = merged.rename(columns={
    "predicted_label_1": "predicted_label_1",
    "confidence_1":      "confidence_1",
    "path_1":            "path_1",
    "predicted_label_2": "predicted_label_2",
    "confidence_2":      "confidence_2",
    "path_2":            "path_2",
})

cols = ["sample_index", "true_label",
        "predicted_label_1", "confidence_1", "path_1",
        "predicted_label_2", "confidence_2", "path_2"]
merged = merged[cols]

merged.to_csv(OUT, index=False)

print(f"Shape: {merged.shape}")
print(f"\nFirst 2 rows:")
print(merged.head(2).to_string())
print(f"\nSaved to: {OUT}")
