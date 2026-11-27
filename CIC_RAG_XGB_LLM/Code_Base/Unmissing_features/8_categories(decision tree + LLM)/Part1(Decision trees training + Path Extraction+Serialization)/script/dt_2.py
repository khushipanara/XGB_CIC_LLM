import pandas as pd
from sklearn.model_selection import train_test_split
#from sklearn.tree import DecisionTreeClassifier
#from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score
from sklearn.preprocessing import LabelEncoder
import matplotlib.pyplot as plt
#from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.tree import _tree
from sklearn.preprocessing import KBinsDiscretizer
import numpy as np
import re
from sklearn.utils import resample
from sklearn.metrics import precision_score, recall_score, f1_score, classification_report

def ndarray_to_formatted_string(ndarray):
    # Convert the NumPy array to a string using array2string, customizing the separator
    string_repr = np.array2string(ndarray, separator=', ')
    # Clean up the string to fit np.array() constructor format for the generated code
    # Remove the leading 'array(' and trailing ')', and replace newlines and multiple spaces
    formatted_string = string_repr.replace('array(', '').replace(')', '').replace('\n', '').replace('      ', ' ')
    return formatted_string.strip()

# Load the dataset
df = pd.read_csv('C:\\Users\\khush\\sem_2\\RA-2026\\XGBoost-model\\CIC_XGB_LLM\\Code_Base\\Unmissing_features\\8_categories(decision tree + LLM)\\Part1(Decision trees training + Path Extraction+Serialization)\\source\\first_50000.csv')
df.rename(columns={'Tot sum': 'Tot_sum'}, inplace=True)
df.rename(columns={'Tot size': 'Tot_size'}, inplace=True)
df.rename(columns={'Protocol Type': 'Protocol_Type'}, inplace=True)

from sklearn.tree import _tree

def tree_to_code(tree, feature_names, target_string, feature_string, filename='tree_code.py'):
    with open(filename, 'w') as file:
        tree_ = tree.tree_
        feature_name = [
            feature_names[i] if i != _tree.TREE_UNDEFINED else "undefined!"
            for i in tree_.feature
        ]
        #print(feature_name)
        feature_names = [f.replace(" ", "_")[:-5] for f in feature_names]
        file.write("#Target Lables:({}):\n".format(target_string))
        file.write("def predict({}):\n".format(feature_string))
        file.write("    dict = {}\n")
        file.write("    threshholds = []\n")

        def recurse(node, depth):
            indent = "    " * depth
            if tree_.feature[node] != _tree.TREE_UNDEFINED:
                name = feature_name[node]
                threshold = tree_.threshold[node]
                file.write("{}if {} <= {}:\n".format(indent, name, np.round(threshold,2)))
                file.write("{}    dict['{}'] = {}\n".format(indent, name, name))
                #file.write("{}    threshholds['{}'] = ['{}', {}]\n".format(indent, name, '<=', np.round(threshold,2)))
                file.write("{}    threshholds.append(['{}', '{}', {}])\n".format(indent, name, '<=', np.round(threshold,2)))
                recurse(tree_.children_left[node], depth + 1)
                file.write("{}else:  # if {} > {}\n".format(indent, name, np.round(threshold,2)))
                file.write("{}    dict['{}'] = {}\n".format(indent, name, name))
                #file.write("{}    threshholds['{}'] = ['{}', {}]\n".format(indent, name, '>', np.round(threshold,2)))
                file.write("{}    threshholds.append(['{}', '{}', {}])\n".format(indent, name, '>', np.round(threshold,2)))
                recurse(tree_.children_right[node], depth + 1)
            else:
                #print(type(tree_.value[node]))
                file.write("{}return {}, dict, threshholds\n".format(indent, ndarray_to_formatted_string(tree_.value[node])))

        recurse(0, 1)

def get_rules(tree, feature_names, class_names):
    tree_ = tree.tree_
    feature_name = [
        feature_names[i] if i != _tree.TREE_UNDEFINED else "undefined!"
        for i in tree_.feature
    ]

    paths = []
    path = []
    
    def recurse(node, path, paths):
        
        if tree_.feature[node] != _tree.TREE_UNDEFINED:
            name = feature_name[node]
            threshold = tree_.threshold[node]
            p1, p2 = list(path), list(path)
            p1 += [f"({name} <= {np.round(threshold, 2)})"]
            recurse(tree_.children_left[node], p1, paths)
            p2 += [f"({name} > {np.round(threshold, 2)})"]
            recurse(tree_.children_right[node], p2, paths)
        else:
            path += [(tree_.value[node], tree_.n_node_samples[node])]
            paths += [path]
            
    recurse(0, path, paths)

    # sort by samples count
    samples_count = [p[-1][1] for p in paths]
    ii = list(np.argsort(samples_count))
    paths = [paths[i] for i in reversed(ii)]
    
    rules = []
    for path in paths:
        rule = "if "
        
        for p in path[:-1]:
            if rule != "if ":
                rule += " and "
            rule += str(p)
        rule += " then "
        if class_names is None:
            rule += "response: "+str(np.round(path[-1][0][0][0],3))
        else:
            classes = path[-1][0][0]
            l = np.argmax(classes)
            # print(l)
            # print(len(class_names))
            rule += f"class: {class_names[l]} (proba: {np.round(100.0*classes[l]/np.sum(classes),2)}%)"
        rule += f" | based on {path[-1][1]:,} samples"
        rules += [rule]
        
    return rules

# Extract feature names (all column names except the last one)
feature_names = df.columns[:-1]
formatted_features = ', '.join(feature_names)
#print(formatted_features)

X = df.iloc[:, :-1]
y = df.iloc[:, -1]
target_name = y.unique()
formatted_targets = ', '.join(target_name)
#print(formatted_targets)
le = LabelEncoder().fit(y)
y_enc = pd.Series(le.transform(y), index=y.index, name=y.name)
X_train, X_test, y_train, y_test = train_test_split(X, y_enc, test_size=4000, random_state=2)



# Combine X_test and y_test_df
#combined_test = pd.concat([X_test, y_test], axis=1)
combined_test = pd.concat(
    [X_test, pd.Series(le.inverse_transform(y_test), index=X_test.index, name=y.name)],
    axis=1,
)

# Save the combined DataFrame to a CSV file
combined_test.to_csv('C:\\Users\\khush\\sem_2\\RA-2026\\XGBoost-model\\CIC_XGB_LLM\\Code_Base\\Unmissing_features\\8_categories(decision tree + LLM)\\Part1(Decision trees training + Path Extraction+Serialization)\\source\\dt2_combined_test.csv', index=False)


depth = 9
# 2 77
# 17 78.95
# dt_clf = DecisionTreeClassifier(max_depth=depth, max_features='sqrt', random_state=2)
dt_clf = XGBClassifier(
    n_estimators=300,
    max_depth=depth,
    learning_rate=0.1,
    subsample=0.8,
    colsample_bytree=0.7,      # the one that makes seeds diverge
    tree_method="hist",        # much faster on 46k rows
    verbosity=0,
    n_jobs=-1,
    random_state=2,
)
dt_clf.fit(X_train, y_train)

importances = dt_clf.feature_importances_
# print("Feature importances:", importances)

dt_predictions = dt_clf.predict(X_test)
dt_accuracy = accuracy_score(y_test, dt_predictions)
print(f"Depth: {depth} \nAccuracy: {dt_accuracy:.4f}")

"""y_pred = dt_clf.predict(X_test)
precision = precision_score(y_test, y_pred, average='macro')
recall = recall_score(y_test, y_pred, average='macro')
f1 = f1_score(y_test, y_pred, average='macro')

print("Precision: {:.2f}".format(precision))
print("Recall: {:.2f}".format(recall))
print("F1 Score: {:.2f}".format(f1))"""

y_pred = dt_clf.predict(X_test)

y_test_lbl = le.inverse_transform(y_test)
y_pred_lbl = le.inverse_transform(y_pred)

print(f"Depth: {depth} \nAccuracy: {accuracy_score(y_test_lbl, y_pred_lbl):.4f}")
print("Precision: {:.2f}".format(precision_score(y_test_lbl, y_pred_lbl, average='macro', zero_division=0)))
print("Recall:    {:.2f}".format(recall_score(y_test_lbl, y_pred_lbl, average='macro', zero_division=0)))
print("F1 Score:  {:.2f}".format(f1_score(y_test_lbl, y_pred_lbl, average='macro', zero_division=0)))
print(classification_report(y_test_lbl, y_pred_lbl, zero_division=0))

# --- Skipped: tree_to_code / get_rules / export_text all read dt_clf.tree_,
# --- a single-tree attribute that XGBClassifier doesn't have (it has
# --- .estimators_, a list of many trees, instead). These would crash here, so
# --- they're commented out. Note: find_paths_*.ipynb / path_search_revised_*.py
# --- do NOT regenerate from dt_clf anyway - they use an already-frozen,
# --- hand-written snapshot of the original decision tree's rules, so skipping
# --- this export has no effect on the rest of the pipeline either way.
# tree_rules = tree_to_code(dt_clf, feature_names, formatted_targets, formatted_features, "code_form/1_code_form_temp.py")

# tree_rules = get_rules(dt_clf, feature_names, target_name)
# with open(f'natural_language_form/1_decision_tree_rule-{depth}-natrual_language_temp.txt', 'w') as file:
#     for line in tree_rules:
#         # Write each string to a new line in the text file
#         file.write(line + '\n')

# feature_names = X.columns
# tree_rules = export_text(dt_clf, feature_names=list(feature_names))
# with open(f'rules&thresholds/decision_tree_rule-{depth}_2rd_temp.txt', 'w') as file:
#     file.write(tree_rules)

print("Skipped path/rule export (XGBClassifier has no single .tree_) - see comment above. Accuracy/Precision/Recall/F1 above are still valid.")
