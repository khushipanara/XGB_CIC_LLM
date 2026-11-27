import json
import re
import csv

VALID_LABELS = {'Normal', 'DoS', 'Reconnaissance', 'ARP'}

INTEGRATED_CSV  = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\output\analysis_input_without_prob.jsonl'
RESULTS_JSONL   = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\output\analysis_input_without_prob_results.jsonl'
INTEGRATED_INPUT = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\integrated_input.csv'
OUTPUT_CSV      = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Part2\output\parsed_without_prob.csv'

NORMALIZE = {'Recon': 'Reconnaissance'}

def parse_response(text):
    # Primary: "attack category:" or "Attack_category:" followed by a label word
    m = re.search(r'(?i)attack[_ ]category[:\s]+\*{0,2}\s*([A-Za-z]+)\*{0,2}', text)
    if m:
        candidate = NORMALIZE.get(m.group(1).strip(), m.group(1).strip())
        if candidate in VALID_LABELS:
            return candidate

    # Fallback: scan full text for any valid label
    for label in ('Reconnaissance', 'Normal', 'DoS', 'ARP', 'Recon'):
        if re.search(r'\b' + label + r'\b', text):
            return NORMALIZE.get(label, label)

    return 'Unknown'

# Load ground truth and DT predictions
with open(INTEGRATED_INPUT, newline='', encoding='utf-8') as f:
    rows = list(csv.DictReader(f))

# Load LLM responses (each line is a JSON-encoded string)
with open(RESULTS_JSONL, encoding='utf-8') as f:
    responses = [json.loads(line) for line in f]

assert len(rows) == len(responses), (
    f"Row count mismatch: CSV={len(rows)}, JSONL={len(responses)}"
)

parsed_ok = 0
unknown_count = 0
out_rows = []

for row, response in zip(rows, responses):
    llm_pred = parse_response(response)
    if llm_pred == 'Unknown':
        unknown_count += 1
    else:
        parsed_ok += 1

    out_rows.append({
        'sample_index':          row['sample_index'],
        'true_label':            row['true_label'],
        'predicted_label_tree1': row['predicted_label_1'],
        'predicted_label_tree2': row['predicted_label_2'],
        'llm_prediction':        llm_pred,
    })

with open(OUTPUT_CSV, 'w', newline='', encoding='utf-8') as f:
    writer = csv.DictWriter(f, fieldnames=[
        'sample_index', 'true_label',
        'predicted_label_tree1', 'predicted_label_tree2', 'llm_prediction'
    ])
    writer.writeheader()
    writer.writerows(out_rows)

print(f"Parsed successfully : {parsed_ok}")
print(f"Unknown             : {unknown_count}")
print(f"Saved to            : {OUTPUT_CSV}")
