"""
RAG evaluation - parse the gpt-3.5-turbo-16k responses to the RAG-augmented
prompts, merge with ground truth, and report accuracy/precision/recall/F1 for
both the with-confidence and without-confidence scenarios. Also prints the
same metrics for the backed-up pre-RAG baseline (dt_compare/baseline_no_rag/)
so the two can be compared directly.

Reuses the same response-parsing regex as 2.3-file_integration.py. Writes
updated_matching_predictions_with_prob.json / _without_prob.json and
output/data_with_prob.json / data_without_prob.json (same schema/paths as the
original 2.3/2.4 scripts), so 3.0-evaluation.py keeps working unmodified.
"""
import json
import os
import re
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

HERE = os.path.dirname(__file__)

VALID_TRAFFIC_TYPES = [
    'Benign Traffic', 'BenignTraffic', 'DDoS', 'Brute_Force', 'Spoofing',
    'DoS', 'Recon', 'Web-Based', 'Mirai',
]


def parse_response(response):
    """Same extraction logic as 2.3-file_integration.py's parse_response."""
    m = re.search(r'Most likely type of traffic:\s*\*{0,2}\s*([\w-]+)', response)
    candidate = m.group(1).strip() if m else None

    if candidate not in VALID_TRAFFIC_TYPES:
        fallback = re.search(
            r'\b(BenignTraffic|Benign Traffic|DDoS|Brute_Force|Spoofing|DoS|Recon|Web-Based|Mirai)\b',
            response
        )
        candidate = fallback.group(1).strip() if fallback else None

    if candidate == 'Benign Traffic':
        candidate = 'BenignTraffic'

    if candidate not in VALID_TRAFFIC_TYPES:
        return None

    first_newline = response.find('\n')
    rationale = response[first_newline:].strip() if first_newline != -1 else ''
    return {"traffic_type": candidate, "chosen_path_and_rationale": rationale}


def run_scenario(results_filename, updated_output_name, data_output_name):
    with open(os.path.join(HERE, 'matching_predictions_with_rag.json')) as f:
        original_data = json.load(f)

    with open(os.path.join(HERE, results_filename)) as f:
        responses = [json.loads(line) for line in f]

    assert len(responses) == len(original_data), (
        f"Mismatch: {len(responses)} responses vs {len(original_data)} entries in {results_filename}"
    )

    unparsed = 0
    for entry, response in zip(original_data, responses):
        parsed = parse_response(response)
        if parsed is None:
            unparsed += 1
            entry['gpt_choice'] = entry['Prediction_1']  # same fallback style as 2.4-file_integration.py
            entry['gpt_reason'] = "Data unavailable for prediction."
        else:
            entry['gpt_choice'] = parsed['traffic_type']
            entry['gpt_reason'] = parsed['chosen_path_and_rationale']

    with open(os.path.join(HERE, updated_output_name), 'w') as f:
        json.dump(original_data, f, indent=4)
    with open(os.path.join(HERE, 'output', data_output_name), 'w') as f:
        json.dump(original_data, f, indent=4)

    labels = [e['Label'] for e in original_data]
    preds = [e['gpt_choice'] for e in original_data]
    return {
        "n": len(original_data),
        "unparsed": unparsed,
        "accuracy": accuracy_score(labels, preds),
        "precision": precision_score(labels, preds, average='macro', zero_division=0),
        "recall": recall_score(labels, preds, average='macro', zero_division=0),
        "f1": f1_score(labels, preds, average='macro', zero_division=0),
    }


def baseline_metrics(updated_predictions_filename):
    with open(os.path.join(HERE, updated_predictions_filename)) as f:
        data = json.load(f)
    labels = [e['Label'] for e in data]
    preds = [e['gpt_choice'] for e in data]
    return {
        "n": len(data),
        "accuracy": accuracy_score(labels, preds),
        "precision": precision_score(labels, preds, average='macro', zero_division=0),
        "recall": recall_score(labels, preds, average='macro', zero_division=0),
        "f1": f1_score(labels, preds, average='macro', zero_division=0),
    }


def fmt(m):
    return f"n={m['n']:<4} accuracy={m['accuracy']:.4f} precision={m['precision']:.4f} recall={m['recall']:.4f} f1={m['f1']:.4f}"


if __name__ == '__main__':
    rag_with_prob = run_scenario('analysis_input_with_prob_results.jsonl', 'updated_matching_predictions_with_prob.json', 'data_with_prob.json')
    rag_without_prob = run_scenario('analysis_input_without_prob_results.jsonl', 'updated_matching_predictions_without_prob.json', 'data_without_prob.json')

    base_with_prob = baseline_metrics('updated_matching_predictions_with_prob.json')
    base_without_prob = baseline_metrics('updated_matching_predictions_without_prob.json')

    print("=== With confidence score ===")
    print("baseline (no RAG): ", fmt(base_with_prob))
    print("RAG-augmented:     ", fmt(rag_with_prob), f"unparsed={rag_with_prob['unparsed']}")
    print()
    print("=== Without confidence score ===")
    print("baseline (no RAG): ", fmt(base_without_prob))
    print("RAG-augmented:     ", fmt(rag_without_prob), f"unparsed={rag_without_prob['unparsed']}")
