import json
import re

VALID_LABELS = ['DoS', 'Reconnaissance', 'ARP', 'Normal']

def parse_response(response):
    # Primary: "Predicted Attack_category: <label>"
    m = re.search(r'Predicted Attack_category:\s*\*{0,2}\s*([\w]+)', response)
    candidate = m.group(1).strip() if m else None

    # Normalize Recon -> Reconnaissance
    if candidate == 'Recon':
        candidate = 'Reconnaissance'

    # Fallback: scan full response for any valid label
    if candidate not in VALID_LABELS:
        fb = re.search(r'\b(DoS|Reconnaissance|Recon|ARP|Normal)\b', response)
        if fb:
            candidate = fb.group(1)
            if candidate == 'Recon':
                candidate = 'Reconnaissance'

    if candidate not in VALID_LABELS:
        print(f"  [WARN] No valid label found, got: '{candidate}'")
        candidate = 'Unknown'

    first_newline = response.find('\n')
    rationale = response[first_newline:].strip() if first_newline != -1 else ''

    return {'attack_category': candidate, 'rationale': rationale}


with open(r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\input\matching_integrated_data.json') as f:
    original_data = json.load(f)

with open(r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\output\analysis_input_results.jsonl') as f:
    responses = [json.loads(line) for line in f]

assert len(responses) == len(original_data), (
    f"Mismatch: {len(responses)} responses vs {len(original_data)} entries"
)

correct = 0
for entry, response in zip(original_data, responses):
    parsed = parse_response(response)
    predicted = parsed['attack_category']
    rationale = parsed['rationale']

    if predicted == entry[1]:
        correct += 1

    entry.append(predicted)
    entry.append(rationale)

accuracy = correct / len(original_data)
print(f"Number of correct predictions (out of {len(original_data)}): {correct}")
print(f"Accuracy: {accuracy:.4f} ({accuracy*100:.2f}%)")

out_path = r'D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\output\analysis_input_results_without_prob.json'
with open(out_path, 'w') as f:
    json.dump(original_data, f, indent=4)

print(f"Saved to: {out_path}")
