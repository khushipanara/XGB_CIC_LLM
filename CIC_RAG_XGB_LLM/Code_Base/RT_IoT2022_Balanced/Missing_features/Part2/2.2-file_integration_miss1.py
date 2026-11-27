import json

with open(r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\output\analysis_input_results_without_prob.json') as f:
    gpt_data = json.load(f)

with open(r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\input\integrated_data.json') as f:
    all_data = json.load(f)

# Build lookup: row_index -> (predicted_label, rationale)
gpt_lookup = {entry[0]: (entry[3], entry[4]) for entry in gpt_data}

DEFAULT_RATIONALE = "Data unavailable for prediction."

rows_with_gpt = 0
rows_with_fallback = 0

for item in all_data:
    row = item[0]
    if row in gpt_lookup:
        predicted, rationale = gpt_lookup[row]
        item.append(predicted)
        item.append(rationale)
        rows_with_gpt += 1
    else:
        # Fall back to first tree's first path prediction
        fallback_pred = item[2]["first_tree"][0][2]
        item.append(fallback_pred)
        item.append(DEFAULT_RATIONALE)
        rows_with_fallback += 1

out_path = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\output\final_data_without_prob.json'
with open(out_path, 'w') as f:
    json.dump(all_data, f, indent=4)

print(f"Total rows:           {len(all_data)}")
print(f"Rows with GPT pred:   {rows_with_gpt}")
print(f"Rows using fallback:  {rows_with_fallback}")
print(f"Saved to: {out_path}")
