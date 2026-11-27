import json

DT1_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part1\output\dt_1_missing_1.json"
DT2_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part1\output\dt_2_missing_1.json"
OUT_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\input\integrated_data.json"

with open(DT1_PATH, "r") as f:
    list1 = json.load(f)
with open(DT2_PATH, "r") as f:
    list2 = json.load(f)

output_data = []
for idx, (item1, item2) in enumerate(zip(list1, list2)):
    label  = item1[0]
    path_1 = item1[1]
    path_2 = item2[1]
    output_data.append([idx, label, {"first_tree": path_1, "second_tree": path_2}])

with open(OUT_PATH, "w") as f:
    json.dump(output_data, f, indent=4)

print(f"Total entries written: {len(output_data)}")
print(f"Saved to: {OUT_PATH}")
