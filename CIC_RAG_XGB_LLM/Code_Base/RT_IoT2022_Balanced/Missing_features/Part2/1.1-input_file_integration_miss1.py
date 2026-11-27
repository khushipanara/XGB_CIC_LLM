import json

IN_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\input\integrated_data.json"
OUT_PATH = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\input\matching_integrated_data.json"

with open(IN_PATH, "r") as f:
    data = json.load(f)


def remove_duplicates(paths):
    seen = set()
    unique = []
    for item in paths:
        key = json.dumps(item, sort_keys=True)
        if key not in seen:
            unique.append(item)
            seen.add(key)
    return unique


output_data = []
reject_f1 = reject_f2 = reject_f3 = 0

for entry in data:
    idx, label, trees = entry
    path_1 = trees["first_tree"]
    path_2 = trees["second_tree"]

    set1 = set(p[2] for p in path_1)   # predicted classes from tree 1
    set2 = set(p[2] for p in path_2)   # predicted classes from tree 2

    # Filter 3: both trees must have at least one path
    if len(set1) == 0 or len(set2) == 0:
        reject_f3 += 1
        continue

    # Filter 1: at least one path from either tree predicts the true label
    check = any(p[2] == label for p in path_1) or any(p[2] == label for p in path_2)
    if not check:
        reject_f1 += 1
        continue

    # Filter 2: trees disagree OR one tree has multiple different predicted labels
    disagree = len(set1) > 1 or len(set2) > 1 or set1.isdisjoint(set2)
    if not disagree:
        reject_f2 += 1
        continue

    output_data.append([
        idx,
        label,
        {
            "first_tree":  remove_duplicates(path_1),
            "second_tree": remove_duplicates(path_2),
        }
    ])

with open(OUT_PATH, "w") as f:
    json.dump(output_data, f, indent=4)

total      = len(data)
passing    = len(output_data)
rejected   = total - passing

print(f"Total input entries  : {total}")
print(f"Entries passing      : {passing}")
print(f"Entries rejected     : {rejected}")
print(f"  Rejected by F3 (empty paths)      : {reject_f3}")
print(f"  Rejected by F1 (no true-label hit): {reject_f1}")
print(f"  Rejected by F2 (no disagreement)  : {reject_f2}")
print(f"Saved to: {OUT_PATH}")
