import json

IN_PATH  = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\input\matching_integrated_data.json"
OUT_PATH = r"D:\KP_IDS-LLM\Code_Base\RT_IoT2022_Balanced\Missing_features\Part2\miss1\output\analysis_input.jsonl"

SYSTEM_PROMPT = (
    "You are an expert Intrusion Detection System (IDS) analyst specializing in the RT-IoT2022 dataset. "
    "Your task is to evaluate decision paths from two different decision trees analyzing network traffic data, "
    "where missing features are marked as 'unknown'. Each tree may present multiple paths due to the missing features. "
    "Begin your response by stating 'Predicted Attack_category: ' and choose exactly from "
    "['DoS', 'Reconnaissance', 'ARP', 'Normal']. "
    "Then specify 'The most plausible path is from [path number] of the first tree' or "
    "'The most plausible path is from [path number] of the second tree', choosing the path that best explains "
    "the network traffic based on the descriptions, where missing features are noted as 'unknown'. "
    "Provide a rationale for your choice.\n\n"
    "Below are the brief definitions for each category.\n"
    "DoS (Denial of Service): An attack that aims to make a network service unavailable to its intended users "
    "by overwhelming it with a flood of illegitimate requests. Features include a high number of requests to a "
    "single target, unusual traffic patterns, and service unavailability.\n"
    "Reconnaissance: The process of gathering information about a network to identify potential vulnerabilities "
    "before launching an attack. Features include network scanning, port scanning, and traffic probing for "
    "information gathering.\n"
    "ARP (ARP Poisoning): An attack where the attacker sends fake ARP (Address Resolution Protocol) messages "
    "to link the attacker's MAC address with the IP address of a legitimate network host. Features include "
    "unusual ARP traffic patterns and IP-MAC mapping anomalies.\n"
    "Normal: Legitimate network traffic with no malicious intent. Features include normal packet sizes, "
    "typical port usage, standard protocols, and expected traffic patterns."
)


def format_path(description, prediction, path_num):
    return (
        f"Path {path_num}:\n"
        f"Path_Description: {description}\n"
        f"Prediction result for above path description: {prediction}"
    )


def generate_query(entry):
    idx, label, trees = entry
    tree_blocks = []
    for tree_name, paths in trees.items():
        path_strs = [
            format_path(p[1], p[2], i + 1)
            for i, p in enumerate(paths)
        ]
        tree_blocks.append(f"Paths from {tree_name}:\n" + "\n\n".join(path_strs))

    return (
        "Please evaluate the following different paths generated from 2 different decision trees "
        "and choose the most likely attack category for this network traffic. "
        "Missing features are marked as 'unknown'. "
        "Provide reasons for your choice:\n\n"
        + "\n\n".join(tree_blocks)
    )


def create_entry(entry):
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user",   "content": generate_query(entry)},
    ]


with open(IN_PATH, "r") as f:
    data = json.load(f)

with open(OUT_PATH, "w") as f:
    for entry in data:
        f.write(json.dumps(create_entry(entry)) + "\n")

print(f"Total entries written: {len(data)}")
print(f"Saved to: {OUT_PATH}")
