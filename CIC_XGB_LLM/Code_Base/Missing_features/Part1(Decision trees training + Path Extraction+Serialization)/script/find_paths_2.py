#!/usr/bin/env python
# coding: utf-8

# In[ ]:


import pandas as pd
from sklearn.model_selection import train_test_split
#from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score
import matplotlib.pyplot as plt
#from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.tree import _tree
from sklearn.preprocessing import KBinsDiscretizer
import numpy as np
import re
import random
import copy
import json


# In[2]:


# Script Outline
# Input: row
# Output: paths(num >=1)
# For each entry, there should be (path, prediction, accuracy, the missing features)
# Path shoud have a dict of each values 
# Note: There should be a measture for the missing features
#       Broken Path(features all missing) should be handled


# In[3]:


pd.set_option('display.max_columns', None)


# In[4]:


pd.set_option('display.max_rows', None)  # None means unlimited
pd.set_option('display.max_columns', None)  # None means unlimited
pd.set_option('display.width', 1000)  # Adjust width to accommodate more columns


# In[ ]:


all_features = [
    'id_orig_p', 'id_resp_p', 'proto', 'service', 'flow_duration',
    'fwd_pkts_tot', 'bwd_pkts_tot', 'fwd_data_pkts_tot', 'bwd_data_pkts_tot',
    'fwd_pkts_per_sec', 'bwd_pkts_per_sec', 'flow_pkts_per_sec', 'down_up_ratio',
    'fwd_header_size_tot', 'fwd_header_size_min', 'fwd_header_size_max',
    'bwd_header_size_tot', 'bwd_header_size_min', 'bwd_header_size_max',
    'flow_FIN_flag_count', 'flow_SYN_flag_count', 'flow_RST_flag_count',
    'fwd_PSH_flag_count', 'bwd_PSH_flag_count', 'flow_ACK_flag_count',
    'fwd_URG_flag_count', 'bwd_URG_flag_count', 'flow_CWR_flag_count',
    'flow_ECE_flag_count', 'fwd_pkts_payload_min', 'fwd_pkts_payload_max',
    'fwd_pkts_payload_tot', 'fwd_pkts_payload_avg', 'fwd_pkts_payload_std',
    'bwd_pkts_payload_min', 'bwd_pkts_payload_max', 'bwd_pkts_payload_tot',
    'bwd_pkts_payload_avg', 'bwd_pkts_payload_std', 'flow_pkts_payload_min',
    'flow_pkts_payload_max', 'flow_pkts_payload_tot', 'flow_pkts_payload_avg',
    'flow_pkts_payload_std', 'fwd_iat_min', 'fwd_iat_max', 'fwd_iat_tot',
    'fwd_iat_avg', 'fwd_iat_std', 'bwd_iat_min', 'bwd_iat_max', 'bwd_iat_tot',
    'bwd_iat_avg', 'bwd_iat_std', 'flow_iat_min', 'flow_iat_max', 'flow_iat_tot',
    'flow_iat_avg', 'flow_iat_std', 'payload_bytes_per_second', 'fwd_subflow_pkts',
    'bwd_subflow_pkts', 'fwd_subflow_bytes', 'bwd_subflow_bytes', 'fwd_bulk_bytes',
    'bwd_bulk_bytes', 'fwd_bulk_packets', 'bwd_bulk_packets', 'fwd_bulk_rate',
    'bwd_bulk_rate', 'active_min', 'active_max', 'active_tot', 'active_avg',
    'active_std', 'idle_min', 'idle_max', 'idle_tot', 'idle_avg', 'idle_std',
   'fwd_init_window_size', 'bwd_init_window_size', 'fwd_last_window_size'
]

numerical_features = all_features

flag_features = []


# In[ ]:

import os
os.makedirs('../missing_feature/1_missing', exist_ok=True)
 #REPLACE WITH
df = pd.read_csv('source/first_50000.csv')     # the CICIoT2023 file dt_2.py trains on

df = df.drop(columns=['Unnamed: 0'], errors='ignore')
df.columns = [re.sub(r'[^0-9a-zA-Z_]', '_', c) for c in df.columns]
if 'label' not in df.columns:
    df = df.rename(columns={df.columns[-1]: 'label'})

# derive feature list from the data — never hardcode another dataset's columns
all_features = [c for c in df.columns if c != 'label']
numerical_features = all_features
flag_features = []

REQUIRED = {'Variance','IAT','Tot_sum','Tot_size','Header_Length','Magnitue',
            'Number','Covariance','Std','Min','Max','AVG','Rate','Srate',
            'Radius','Weight','Duration','flow_duration','Protocol_Type',
            'ack_count','syn_count','fin_count','urg_count','rst_count',
            'fin_flag_number','syn_flag_number','rst_flag_number',
            'ack_flag_number','psh_flag_number',
            'TCP','UDP','HTTP','HTTPS','DNS','SSH','LLC','ICMP'}
missing = REQUIRED - set(df.columns)
if missing:
    raise SystemExit(
        f"\nWrong dataset. classify() was generated from CICIoT2023.\n"
        f"Missing {len(missing)} columns: {sorted(missing)}\n"
        f"Loaded columns: {list(df.columns)}\n"
    )

# In[ ]:


#df = df.groupby('label').sample(n=312, random_state=42)
min_count = df['label'].value_counts().min()
n_per_class = min(312, min_count)
partial_df = df.groupby('label').sample(n=n_per_class, random_state=42)
print(f"Sampling {n_per_class} per class")


# In[10]:


def classify(data):
    global all_entries_res
    potential_paths = []
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] <= 898.52) or (data['Tot_size'] == -1)) and ((data['Tot_sum'] > 3874.0) or (data['Tot_sum'] == -1)) and ((data['Covariance'] <= 661932.61) or (data['Covariance'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'Covariance': data['Covariance']}
        potential_paths.append([feature_dict, 'Mirai', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 83199244.0) or (data['IAT'] == -1)) and ((data['Header_Length'] <= 164437.34) or (data['Header_Length'] == -1)) and ((data['fin_count'] <= 0.49) or (data['fin_count'] == -1)) and ((data['SSH'] <= 0.5) or (data['SSH'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Header_Length': data['Header_Length'], 'fin_count': data['fin_count'], 'SSH': data['SSH']}
        potential_paths.append([feature_dict, 'Brute_Force', 31.31])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] > 166551400.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT']}
        potential_paths.append([feature_dict, 'Brute_Force', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 286.65) or (data['Tot_size'] == -1)) and ((data['IAT'] <= 166499176.0) or (data['IAT'] == -1)) and ((data['Header_Length'] <= 114323.2) or (data['Header_Length'] == -1)) and ((data['Variance'] <= 0.91) or (data['Variance'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Web-Based', 37.38])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] > 7.33) or (data['Number'] == -1)) and ((data['IAT'] <= 83033560.0) or (data['IAT'] == -1)) and ((data['Tot_size'] > 50.01) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'IAT': data['IAT'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] > 166499168.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number']}
        potential_paths.append([feature_dict, 'BenignTraffic', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] > 60.77) or (data['Duration'] == -1)) and ((data['fin_flag_number'] <= 0.5) or (data['fin_flag_number'] == -1)) and ((data['IAT'] > 83009724.0) or (data['IAT'] == -1)) and ((data['Variance'] <= 0.3) or (data['Variance'] == -1)) and ((data['rst_flag_number'] <= 0.5) or (data['rst_flag_number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration'], 'fin_flag_number': data['fin_flag_number'], 'IAT': data['IAT'], 'rst_flag_number': data['rst_flag_number']}
        potential_paths.append([feature_dict, 'DDoS', 99.91])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] > 60.77) or (data['Duration'] == -1)) and ((data['fin_flag_number'] <= 0.5) or (data['fin_flag_number'] == -1)) and ((data['IAT'] <= 83009724.0) or (data['IAT'] == -1)) and ((data['Weight'] > 135.2) or (data['Weight'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration'], 'fin_flag_number': data['fin_flag_number'], 'IAT': data['IAT'], 'Weight': data['Weight']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] > 7.33) or (data['Number'] == -1)) and ((data['IAT'] > 83033560.0) or (data['IAT'] == -1)) and ((data['Duration'] > 59.44) or (data['Duration'] == -1)) and ((data['Weight'] <= 193.08) or (data['Weight'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'IAT': data['IAT'], 'Duration': data['Duration'], 'Weight': data['Weight']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] <= 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] <= 167246344.0) or (data['IAT'] == -1)) and ((data['Duration'] <= 239.9) or (data['Duration'] == -1)) and ((data['flow_duration'] > 1.56) or (data['flow_duration'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Duration': data['Duration'], 'flow_duration': data['flow_duration'], 'HTTP': data['HTTP']}
        potential_paths.append([feature_dict, 'Spoofing', 85.48])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] <= 1.5) or (data['Protocol_Type'] == -1)) and ((data['LLC'] > 0.5) or (data['LLC'] == -1)) and ((data['Radius'] <= 1.72) or (data['Radius'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'LLC': data['LLC'], 'Radius': data['Radius']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 83199244.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 164437.34) or (data['Header_Length'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['syn_count'] > 0.05) or (data['syn_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Header_Length': data['Header_Length'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'BenignTraffic', 70.37])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] > 7.33) or (data['Number'] == -1)) and ((data['IAT'] <= 83033560.0) or (data['IAT'] == -1)) and ((data['Tot_size'] <= 50.01) or (data['Tot_size'] == -1)) and ((data['Number'] > 9.33) or (data['Number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'IAT': data['IAT'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] > 83199244.0) or (data['IAT'] == -1)) and ((data['Variance'] > 0.97) or (data['Variance'] == -1)) and ((data['rst_count'] <= 274.95) or (data['rst_count'] == -1)) and ((data['urg_count'] > 0.55) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'rst_count': data['rst_count'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Recon', 58.99])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 83199244.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 164437.34) or (data['Header_Length'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'BenignTraffic', 45.63])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] > 60.77) or (data['Duration'] == -1)) and ((data['fin_flag_number'] > 0.5) or (data['fin_flag_number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration'], 'fin_flag_number': data['fin_flag_number']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 83199244.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 164437.34) or (data['Header_Length'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Spoofing', 60.03])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] <= 58.5) or (data['Min'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['Radius'] > 95.15) or (data['Radius'] == -1)) and ((data['Srate'] <= 22.41) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'syn_flag_number': data['syn_flag_number'], 'Radius': data['Radius'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Web-Based', 61.36])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 286.65) or (data['Tot_size'] == -1)) and ((data['IAT'] <= 166499176.0) or (data['IAT'] == -1)) and ((data['Header_Length'] <= 114323.2) or (data['Header_Length'] == -1)) and ((data['Variance'] > 0.91) or (data['Variance'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Recon', 56.31])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] <= 58.5) or (data['Min'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['Radius'] <= 95.15) or (data['Radius'] == -1)) and ((data['Tot_sum'] > 1252.5) or (data['Tot_sum'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'syn_flag_number': data['syn_flag_number'], 'Radius': data['Radius']}
        potential_paths.append([feature_dict, 'Web-Based', 45.85])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] <= 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] > 167246344.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] <= 166850792.0) or (data['IAT'] == -1)) and ((data['Header_Length'] <= 25548.55) or (data['Header_Length'] == -1)) and ((data['IAT'] > 166846200.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] > 6.83) or (data['Protocol_Type'] == -1)) and ((data['Variance'] <= 0.2) or (data['Variance'] == -1)) and ((data['Tot_size'] <= 378.72) or (data['Tot_size'] == -1)) and ((data['Number'] > 7.27) or (data['Number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type'], 'Tot_size': data['Tot_size'], 'Number': data['Number']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 83199244.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 164437.34) or (data['Header_Length'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['syn_count'] <= 0.05) or (data['syn_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Header_Length': data['Header_Length'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'BenignTraffic', 56.51])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] > 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] <= 166729208.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] > 58.5) or (data['Min'] == -1)) and ((data['rst_count'] > 0.25) or (data['rst_count'] == -1)) and ((data['Header_Length'] <= 66870.45) or (data['Header_Length'] == -1)) and ((data['Radius'] > 50.4) or (data['Radius'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'rst_count': data['rst_count'], 'Header_Length': data['Header_Length'], 'Radius': data['Radius']}
        potential_paths.append([feature_dict, 'Web-Based', 74.52])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 68.7) or (data['Tot_size'] == -1)) and ((data['Srate'] > 9.22) or (data['Srate'] == -1)) and ((data['Min'] > 47.0) or (data['Min'] == -1)) and ((data['syn_count'] <= 1.0) or (data['syn_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate'], 'Min': data['Min'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'Recon', 99.75])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['Weight'] <= 193.08) or (data['Weight'] == -1)) and ((data['ack_count'] <= 0.3) or (data['ack_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Weight': data['Weight'], 'ack_count': data['ack_count']}
        potential_paths.append([feature_dict, 'BenignTraffic', 52.55])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 83199244.0) or (data['IAT'] == -1)) and ((data['Header_Length'] <= 164437.34) or (data['Header_Length'] == -1)) and ((data['fin_count'] <= 0.49) or (data['fin_count'] == -1)) and ((data['SSH'] > 0.5) or (data['SSH'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Header_Length': data['Header_Length'], 'fin_count': data['fin_count'], 'SSH': data['SSH']}
        potential_paths.append([feature_dict, 'Brute_Force', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] > 83199244.0) or (data['IAT'] == -1)) and ((data['Variance'] <= 0.97) or (data['Variance'] == -1)) and ((data['Magnitue'] <= 32.78) or (data['Magnitue'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Magnitue': data['Magnitue'], 'HTTPS': data['HTTPS']}
        potential_paths.append([feature_dict, 'Recon', 97.81])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] <= 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] <= 167246344.0) or (data['IAT'] == -1)) and ((data['Duration'] <= 239.9) or (data['Duration'] == -1)) and ((data['flow_duration'] <= 1.56) or (data['flow_duration'] == -1)) and ((data['Srate'] <= 742.53) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Duration': data['Duration'], 'flow_duration': data['flow_duration'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 57.43])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 286.65) or (data['Tot_size'] == -1)) and ((data['IAT'] > 166499176.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'BenignTraffic', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 286.65) or (data['Tot_size'] == -1)) and ((data['Number'] <= 7.15) or (data['Number'] == -1)) and ((data['Protocol_Type'] > 13.95) or (data['Protocol_Type'] == -1)) and ((data['Duration'] > 34.8) or (data['Duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Number': data['Number'], 'Protocol_Type': data['Protocol_Type'], 'Duration': data['Duration']}
        potential_paths.append([feature_dict, 'Spoofing', 96.24])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] > 83199244.0) or (data['IAT'] == -1)) and ((data['Variance'] > 0.97) or (data['Variance'] == -1)) and ((data['rst_count'] > 274.95) or (data['rst_count'] == -1)) and ((data['psh_flag_number'] <= 0.5) or (data['psh_flag_number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'rst_count': data['rst_count'], 'psh_flag_number': data['psh_flag_number']}
        potential_paths.append([feature_dict, 'Recon', 90.79])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 68.7) or (data['Tot_size'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['Tot_sum'] <= 936.3) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 50502.1) or (data['Header_Length'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'syn_flag_number': data['syn_flag_number'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Recon', 39.27])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 286.65) or (data['Tot_size'] == -1)) and ((data['IAT'] <= 166499176.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 114323.2) or (data['Header_Length'] == -1)) and ((data['urg_count'] <= 20.65) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Header_Length': data['Header_Length'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Spoofing', 88.12])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 68.7) or (data['Tot_size'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['Tot_sum'] > 936.3) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] <= 417.53) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'syn_flag_number': data['syn_flag_number'], 'Tot_sum': data['Tot_sum']}
        potential_paths.append([feature_dict, 'Recon', 62.4])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 83199244.0) or (data['IAT'] == -1)) and ((data['Header_Length'] <= 164437.34) or (data['Header_Length'] == -1)) and ((data['fin_count'] > 0.49) or (data['fin_count'] == -1)) and ((data['Tot_sum'] <= 4667.86) or (data['Tot_sum'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Header_Length': data['Header_Length'], 'fin_count': data['fin_count'], 'Tot_sum': data['Tot_sum']}
        potential_paths.append([feature_dict, 'Recon', 89.54])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] <= 670.22) or (data['Std'] == -1)) and ((data['Std'] > 70.12) or (data['Std'] == -1)) and ((data['Header_Length'] <= 59558.6) or (data['Header_Length'] == -1)) and ((data['Rate'] > 2.25) or (data['Rate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Web-Based', 62.5])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 286.65) or (data['Tot_size'] == -1)) and ((data['Number'] > 7.15) or (data['Number'] == -1)) and ((data['Covariance'] <= 209448.2) or (data['Covariance'] == -1)) and ((data['Variance'] <= 0.97) or (data['Variance'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Number': data['Number'], 'Covariance': data['Covariance']}
        potential_paths.append([feature_dict, 'Mirai', 98.59])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] <= 60.77) or (data['Duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['Weight'] > 193.08) or (data['Weight'] == -1)) and ((data['Min'] <= 71.4) or (data['Min'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Weight': data['Weight'], 'Min': data['Min']}
        potential_paths.append([feature_dict, 'Spoofing', 51.43])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['Srate'] > 364.06) or (data['Srate'] == -1)) and ((data['AVG'] > 65.98) or (data['AVG'] == -1)) and ((data['syn_count'] <= 1.3) or (data['syn_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'Srate': data['Srate'], 'AVG': data['AVG'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'Spoofing', 98.2])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 286.65) or (data['Tot_size'] == -1)) and ((data['Number'] > 7.15) or (data['Number'] == -1)) and ((data['Covariance'] > 209448.2) or (data['Covariance'] == -1)) and ((data['Weight'] <= 193.08) or (data['Weight'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Number': data['Number'], 'Covariance': data['Covariance'], 'Weight': data['Weight']}
        potential_paths.append([feature_dict, 'DDoS', 94.51])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] <= 7.33) or (data['Number'] == -1)) and ((data['urg_count'] <= 0.25) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] > 0.5) or (data['HTTP'] == -1)) and ((data['AVG'] <= 2934.0) or (data['AVG'] == -1)) and ((data['Srate'] <= 2289.03) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'AVG': data['AVG'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] <= 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] <= 167246344.0) or (data['IAT'] == -1)) and ((data['Duration'] <= 239.9) or (data['Duration'] == -1)) and ((data['flow_duration'] <= 1.56) or (data['flow_duration'] == -1)) and ((data['Srate'] > 742.53) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Duration': data['Duration'], 'flow_duration': data['flow_duration'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 86.62])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 286.65) or (data['Tot_size'] == -1)) and ((data['IAT'] <= 166499176.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 114323.2) or (data['Header_Length'] == -1)) and ((data['urg_count'] > 20.65) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Header_Length': data['Header_Length'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'BenignTraffic', 45.39])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 286.65) or (data['Tot_size'] == -1)) and ((data['Number'] <= 7.15) or (data['Number'] == -1)) and ((data['Protocol_Type'] <= 13.95) or (data['Protocol_Type'] == -1)) and ((data['flow_duration'] <= 74.14) or (data['flow_duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Number': data['Number'], 'Protocol_Type': data['Protocol_Type'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Spoofing', 43.12])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)) and ((data['rst_count'] <= 465.5) or (data['rst_count'] == -1)) and ((data['psh_flag_number'] <= 0.5) or (data['psh_flag_number'] == -1)) and ((data['Weight'] <= 141.55) or (data['Weight'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'rst_count': data['rst_count'], 'psh_flag_number': data['psh_flag_number'], 'Weight': data['Weight']}
        potential_paths.append([feature_dict, 'Web-Based', 62.75])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['Min'] <= 84.4) or (data['Min'] == -1)) and ((data['Number'] > 7.5) or (data['Number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Min': data['Min'], 'Number': data['Number']}
        potential_paths.append([feature_dict, 'DoS', 90.43])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] > 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] > 166729208.0) or (data['IAT'] == -1)) and ((data['IAT'] > 166851008.0) or (data['IAT'] == -1)) and ((data['Srate'] > 81.36) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] <= 58.5) or (data['Min'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['Radius'] > 95.15) or (data['Radius'] == -1)) and ((data['Srate'] > 22.41) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'syn_flag_number': data['syn_flag_number'], 'Radius': data['Radius'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 60.27])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] <= 1.5) or (data['Protocol_Type'] == -1)) and ((data['LLC'] > 0.5) or (data['LLC'] == -1)) and ((data['Radius'] > 1.72) or (data['Radius'] == -1)) and ((data['Min'] <= 54.76) or (data['Min'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'LLC': data['LLC'], 'Radius': data['Radius'], 'Min': data['Min']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] <= 670.22) or (data['Std'] == -1)) and ((data['Std'] <= 70.12) or (data['Std'] == -1)) and ((data['Min'] <= 59.8) or (data['Min'] == -1)) and ((data['urg_count'] <= 179.1) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Min': data['Min'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Web-Based', 44.29])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['Weight'] > 193.08) or (data['Weight'] == -1)) and ((data['Min'] > 71.4) or (data['Min'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Weight': data['Weight'], 'Min': data['Min']}
        potential_paths.append([feature_dict, 'Spoofing', 95.65])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['Srate'] <= 364.06) or (data['Srate'] == -1)) and ((data['syn_count'] <= 0.1) or (data['syn_count'] == -1)) and ((data['Magnitue'] > 11.48) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'Srate': data['Srate'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'Spoofing', 92.75])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] > 83199244.0) or (data['IAT'] == -1)) and ((data['Variance'] <= 0.97) or (data['Variance'] == -1)) and ((data['Magnitue'] > 32.78) or (data['Magnitue'] == -1)) and ((data['Header_Length'] > 6183.24) or (data['Header_Length'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Magnitue': data['Magnitue'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Recon', 83.33])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] <= 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] <= 167246344.0) or (data['IAT'] == -1)) and ((data['Duration'] <= 239.9) or (data['Duration'] == -1)) and ((data['flow_duration'] > 1.56) or (data['flow_duration'] == -1)) and ((data['HTTP'] > 0.5) or (data['HTTP'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Duration': data['Duration'], 'flow_duration': data['flow_duration'], 'HTTP': data['HTTP']}
        potential_paths.append([feature_dict, 'Spoofing', 98.46])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] > 83199244.0) or (data['IAT'] == -1)) and ((data['Variance'] > 0.97) or (data['Variance'] == -1)) and ((data['rst_count'] <= 274.95) or (data['rst_count'] == -1)) and ((data['urg_count'] <= 0.55) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'rst_count': data['rst_count'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Recon', 98.46])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] > 1.5) or (data['Protocol_Type'] == -1)) and ((data['Srate'] > 1.44) or (data['Srate'] == -1)) and ((data['Max'] <= 362.18) or (data['Max'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'Srate': data['Srate'], 'Max': data['Max']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] <= 58.5) or (data['Min'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['Radius'] <= 95.15) or (data['Radius'] == -1)) and ((data['Tot_sum'] <= 1252.5) or (data['Tot_sum'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'syn_flag_number': data['syn_flag_number'], 'Radius': data['Radius']}
        potential_paths.append([feature_dict, 'Spoofing', 45.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['Srate'] <= 364.06) or (data['Srate'] == -1)) and ((data['syn_count'] > 0.1) or (data['syn_count'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'Srate': data['Srate'], 'syn_count': data['syn_count'], 'HTTPS': data['HTTPS']}
        potential_paths.append([feature_dict, 'Web-Based', 34.48])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] > 7.33) or (data['Number'] == -1)) and ((data['IAT'] > 83033560.0) or (data['IAT'] == -1)) and ((data['Duration'] > 59.44) or (data['Duration'] == -1)) and ((data['Weight'] > 193.08) or (data['Weight'] == -1)) and ((data['rst_count'] <= 105.55) or (data['rst_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'IAT': data['IAT'], 'Duration': data['Duration'], 'Weight': data['Weight'], 'rst_count': data['rst_count']}
        potential_paths.append([feature_dict, 'Recon', 96.43])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 68.7) or (data['Tot_size'] == -1)) and ((data['syn_flag_number'] > 0.5) or (data['syn_flag_number'] == -1)) and ((data['Tot_size'] <= 121.15) or (data['Tot_size'] == -1)) and ((data['Tot_size'] <= 107.36) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'syn_flag_number': data['syn_flag_number']}
        potential_paths.append([feature_dict, 'Recon', 96.23])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)) and ((data['rst_count'] > 465.5) or (data['rst_count'] == -1)) and ((data['flow_duration'] > 9.13) or (data['flow_duration'] == -1)) and ((data['Srate'] > 11.33) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'rst_count': data['rst_count'], 'flow_duration': data['flow_duration'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'BenignTraffic', 82.35])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] <= 670.22) or (data['Std'] == -1)) and ((data['Std'] > 70.12) or (data['Std'] == -1)) and ((data['Header_Length'] > 59558.6) or (data['Header_Length'] == -1)) and ((data['IAT'] <= 167246408.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Spoofing', 95.92])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] > 83199244.0) or (data['IAT'] == -1)) and ((data['Variance'] <= 0.97) or (data['Variance'] == -1)) and ((data['Magnitue'] <= 32.78) or (data['Magnitue'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Magnitue': data['Magnitue'], 'HTTPS': data['HTTPS']}
        potential_paths.append([feature_dict, 'Recon', 89.36])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] > 6.83) or (data['Protocol_Type'] == -1)) and ((data['Variance'] > 0.2) or (data['Variance'] == -1)) and ((data['Magnitue'] <= 26.36) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] <= 670.22) or (data['Std'] == -1)) and ((data['Std'] > 70.12) or (data['Std'] == -1)) and ((data['Header_Length'] <= 59558.6) or (data['Header_Length'] == -1)) and ((data['Rate'] <= 2.25) or (data['Rate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Web-Based', 84.44])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] > 166850792.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 167246296.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 68.7) or (data['Tot_size'] == -1)) and ((data['Srate'] <= 9.22) or (data['Srate'] == -1)) and ((data['syn_count'] <= 1.19) or (data['syn_count'] == -1)) and ((data['Max'] > 56.21) or (data['Max'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate'], 'syn_count': data['syn_count'], 'Max': data['Max']}
        potential_paths.append([feature_dict, 'Recon', 86.05])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 68.7) or (data['Tot_size'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['Tot_sum'] <= 936.3) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 50502.1) or (data['Header_Length'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'syn_flag_number': data['syn_flag_number'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'BenignTraffic', 38.1])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] > 58.5) or (data['Min'] == -1)) and ((data['rst_count'] > 0.25) or (data['rst_count'] == -1)) and ((data['Header_Length'] > 66870.45) or (data['Header_Length'] == -1)) and ((data['urg_count'] > 51.05) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'rst_count': data['rst_count'], 'Header_Length': data['Header_Length'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Web-Based', 67.5])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)) and ((data['rst_count'] <= 465.5) or (data['rst_count'] == -1)) and ((data['psh_flag_number'] <= 0.5) or (data['psh_flag_number'] == -1)) and ((data['Weight'] > 141.55) or (data['Weight'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'rst_count': data['rst_count'], 'psh_flag_number': data['psh_flag_number'], 'Weight': data['Weight']}
        potential_paths.append([feature_dict, 'Web-Based', 94.87])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] > 60.77) or (data['Duration'] == -1)) and ((data['fin_flag_number'] <= 0.5) or (data['fin_flag_number'] == -1)) and ((data['IAT'] <= 83009724.0) or (data['IAT'] == -1)) and ((data['Weight'] <= 135.2) or (data['Weight'] == -1)) and ((data['Number'] <= 6.81) or (data['Number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration'], 'fin_flag_number': data['fin_flag_number'], 'IAT': data['IAT'], 'Weight': data['Weight'], 'Number': data['Number']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)) and ((data['rst_count'] > 465.5) or (data['rst_count'] == -1)) and ((data['flow_duration'] <= 9.13) or (data['flow_duration'] == -1)) and ((data['Tot_size'] <= 1599.65) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'rst_count': data['rst_count'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Web-Based', 64.86])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 286.65) or (data['Tot_size'] == -1)) and ((data['Number'] > 7.15) or (data['Number'] == -1)) and ((data['Covariance'] <= 209448.2) or (data['Covariance'] == -1)) and ((data['Variance'] > 0.97) or (data['Variance'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Number': data['Number'], 'Covariance': data['Covariance']}
        potential_paths.append([feature_dict, 'BenignTraffic', 48.65])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] > 670.22) or (data['Std'] == -1)) and ((data['Tot_sum'] > 12664.95) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 94.3) or (data['Tot_size'] == -1)) and ((data['Radius'] <= 2461.64) or (data['Radius'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Tot_size': data['Tot_size'], 'Radius': data['Radius']}
        potential_paths.append([feature_dict, 'Spoofing', 85.71])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 286.65) or (data['Tot_size'] == -1)) and ((data['Number'] > 7.15) or (data['Number'] == -1)) and ((data['Covariance'] > 209448.2) or (data['Covariance'] == -1)) and ((data['Weight'] > 193.08) or (data['Weight'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Number': data['Number'], 'Covariance': data['Covariance'], 'Weight': data['Weight']}
        potential_paths.append([feature_dict, 'BenignTraffic', 71.43])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['Min'] > 84.4) or (data['Min'] == -1)) and ((data['urg_count'] <= 0.0) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Min': data['Min'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Spoofing', 87.5])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] > 891.1) or (data['urg_count'] == -1)) and ((data['Min'] > 1359.2) or (data['Min'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'Min': data['Min']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] > 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] > 166729208.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166851008.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166846248.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] <= 670.22) or (data['Std'] == -1)) and ((data['Std'] <= 70.12) or (data['Std'] == -1)) and ((data['Min'] <= 59.8) or (data['Min'] == -1)) and ((data['urg_count'] > 179.1) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Min': data['Min'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Recon', 82.76])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['Weight'] <= 193.08) or (data['Weight'] == -1)) and ((data['ack_count'] > 0.3) or (data['ack_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Weight': data['Weight'], 'ack_count': data['ack_count']}
        potential_paths.append([feature_dict, 'Recon', 44.83])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 68.7) or (data['Tot_size'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['Tot_sum'] > 936.3) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 417.53) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'syn_flag_number': data['syn_flag_number'], 'Tot_sum': data['Tot_sum']}
        potential_paths.append([feature_dict, 'BenignTraffic', 25.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] <= 58.5) or (data['Min'] == -1)) and ((data['syn_flag_number'] > 0.5) or (data['syn_flag_number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'syn_flag_number': data['syn_flag_number']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 286.65) or (data['Tot_size'] == -1)) and ((data['Number'] <= 7.15) or (data['Number'] == -1)) and ((data['Protocol_Type'] <= 13.95) or (data['Protocol_Type'] == -1)) and ((data['flow_duration'] > 74.14) or (data['flow_duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Number': data['Number'], 'Protocol_Type': data['Protocol_Type'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Brute_Force', 35.71])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] <= 7.33) or (data['Number'] == -1)) and ((data['urg_count'] > 0.25) or (data['urg_count'] == -1)) and ((data['fin_count'] <= 0.05) or (data['fin_count'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['syn_count'] > 1.3) or (data['syn_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'urg_count': data['urg_count'], 'fin_count': data['fin_count'], 'syn_flag_number': data['syn_flag_number'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'Brute_Force', 44.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] <= 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] <= 167246344.0) or (data['IAT'] == -1)) and ((data['Duration'] > 239.9) or (data['Duration'] == -1)) and ((data['Protocol_Type'] <= 8.75) or (data['Protocol_Type'] == -1)) and ((data['IAT'] <= 166846232.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Duration': data['Duration'], 'Protocol_Type': data['Protocol_Type']}
        potential_paths.append([feature_dict, 'Web-Based', 82.61])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] <= 670.22) or (data['Std'] == -1)) and ((data['Std'] <= 70.12) or (data['Std'] == -1)) and ((data['Min'] > 59.8) or (data['Min'] == -1)) and ((data['flow_duration'] <= 612.57) or (data['flow_duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Min': data['Min'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Spoofing', 52.38])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] > 58.5) or (data['Min'] == -1)) and ((data['rst_count'] > 0.25) or (data['rst_count'] == -1)) and ((data['Header_Length'] > 66870.45) or (data['Header_Length'] == -1)) and ((data['urg_count'] <= 51.05) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'rst_count': data['rst_count'], 'Header_Length': data['Header_Length'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Spoofing', 85.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] > 58.5) or (data['Min'] == -1)) and ((data['rst_count'] <= 0.25) or (data['rst_count'] == -1)) and ((data['Magnitue'] > 15.1) or (data['Magnitue'] == -1)) and ((data['flow_duration'] > 12.26) or (data['flow_duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'rst_count': data['rst_count'], 'Magnitue': data['Magnitue'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Web-Based', 60.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['Srate'] > 364.06) or (data['Srate'] == -1)) and ((data['AVG'] > 65.98) or (data['AVG'] == -1)) and ((data['syn_count'] > 1.3) or (data['syn_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'Srate': data['Srate'], 'AVG': data['AVG'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'Spoofing', 61.11])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] > 58.5) or (data['Min'] == -1)) and ((data['rst_count'] <= 0.25) or (data['rst_count'] == -1)) and ((data['Magnitue'] > 15.1) or (data['Magnitue'] == -1)) and ((data['flow_duration'] <= 12.26) or (data['flow_duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'rst_count': data['rst_count'], 'Magnitue': data['Magnitue'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Spoofing', 88.89])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] > 670.22) or (data['Std'] == -1)) and ((data['Tot_sum'] <= 12664.95) or (data['Tot_sum'] == -1)) and ((data['urg_count'] > 18.05) or (data['urg_count'] == -1)) and ((data['Max'] <= 2938.0) or (data['Max'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'urg_count': data['urg_count'], 'Max': data['Max']}
        potential_paths.append([feature_dict, 'Spoofing', 94.44])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)) and ((data['rst_count'] > 465.5) or (data['rst_count'] == -1)) and ((data['flow_duration'] <= 9.13) or (data['flow_duration'] == -1)) and ((data['Tot_size'] > 1599.65) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'rst_count': data['rst_count'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Spoofing', 81.25])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['Srate'] <= 364.06) or (data['Srate'] == -1)) and ((data['syn_count'] > 0.1) or (data['syn_count'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'Srate': data['Srate'], 'syn_count': data['syn_count'], 'HTTPS': data['HTTPS']}
        potential_paths.append([feature_dict, 'Recon', 50.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] <= 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] <= 167246344.0) or (data['IAT'] == -1)) and ((data['Duration'] > 239.9) or (data['Duration'] == -1)) and ((data['Protocol_Type'] <= 8.75) or (data['Protocol_Type'] == -1)) and ((data['IAT'] > 166846232.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Duration': data['Duration'], 'Protocol_Type': data['Protocol_Type']}
        potential_paths.append([feature_dict, 'Recon', 81.25])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 83199244.0) or (data['IAT'] == -1)) and ((data['Header_Length'] <= 164437.34) or (data['Header_Length'] == -1)) and ((data['fin_count'] > 0.49) or (data['fin_count'] == -1)) and ((data['Tot_sum'] > 4667.86) or (data['Tot_sum'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Header_Length': data['Header_Length'], 'fin_count': data['fin_count'], 'Tot_sum': data['Tot_sum']}
        potential_paths.append([feature_dict, 'DoS', 87.5])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Max'] <= 1224.5) or (data['Max'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'Max': data['Max']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] <= 7.33) or (data['Number'] == -1)) and ((data['urg_count'] > 0.25) or (data['urg_count'] == -1)) and ((data['fin_count'] <= 0.05) or (data['fin_count'] == -1)) and ((data['syn_flag_number'] <= 0.5) or (data['syn_flag_number'] == -1)) and ((data['syn_count'] <= 1.3) or (data['syn_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'urg_count': data['urg_count'], 'fin_count': data['fin_count'], 'syn_flag_number': data['syn_flag_number'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] <= 6.83) or (data['Protocol_Type'] == -1)) and ((data['Header_Length'] <= 8176.57) or (data['Header_Length'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] > 670.22) or (data['Std'] == -1)) and ((data['Tot_sum'] <= 12664.95) or (data['Tot_sum'] == -1)) and ((data['urg_count'] > 18.05) or (data['urg_count'] == -1)) and ((data['Max'] > 2938.0) or (data['Max'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'urg_count': data['urg_count'], 'Max': data['Max']}
        potential_paths.append([feature_dict, 'Spoofing', 57.14])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Max'] > 1224.5) or (data['Max'] == -1)) and ((data['Magnitue'] > 49.94) or (data['Magnitue'] == -1)) and ((data['Srate'] > 398.9) or (data['Srate'] == -1)) and ((data['Header_Length'] > 901472.06) or (data['Header_Length'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'Max': data['Max'], 'Magnitue': data['Magnitue'], 'Srate': data['Srate'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] <= 670.22) or (data['Std'] == -1)) and ((data['Std'] > 70.12) or (data['Std'] == -1)) and ((data['Header_Length'] > 59558.6) or (data['Header_Length'] == -1)) and ((data['IAT'] > 167246408.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] <= 166850792.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 25548.55) or (data['Header_Length'] == -1)) and ((data['syn_count'] <= 0.9) or (data['syn_count'] == -1)) and ((data['Tot_size'] <= 88.65) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'syn_count': data['syn_count'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] > 670.22) or (data['Std'] == -1)) and ((data['Tot_sum'] <= 12664.95) or (data['Tot_sum'] == -1)) and ((data['urg_count'] <= 18.05) or (data['urg_count'] == -1)) and ((data['IAT'] <= 167249672.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Recon', 46.15])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 286.65) or (data['Tot_size'] == -1)) and ((data['Number'] <= 7.15) or (data['Number'] == -1)) and ((data['Protocol_Type'] > 13.95) or (data['Protocol_Type'] == -1)) and ((data['Duration'] <= 34.8) or (data['Duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Number': data['Number'], 'Protocol_Type': data['Protocol_Type'], 'Duration': data['Duration']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] > 7.33) or (data['Number'] == -1)) and ((data['IAT'] > 83033560.0) or (data['IAT'] == -1)) and ((data['Duration'] <= 59.44) or (data['Duration'] == -1)) and ((data['urg_count'] <= 17.6) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'IAT': data['IAT'], 'Duration': data['Duration'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] <= 6.83) or (data['Protocol_Type'] == -1)) and ((data['Header_Length'] > 8176.57) or (data['Header_Length'] == -1)) and ((data['Srate'] > 232.33) or (data['Srate'] == -1)) and ((data['Tot_size'] > 354.9) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type'], 'Srate': data['Srate'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'Spoofing', 81.82])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Max'] > 1224.5) or (data['Max'] == -1)) and ((data['Magnitue'] > 49.94) or (data['Magnitue'] == -1)) and ((data['Srate'] <= 398.9) or (data['Srate'] == -1)) and ((data['Min'] <= 1342.0) or (data['Min'] == -1)) and ((data['flow_duration'] > 0.57) or (data['flow_duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'Max': data['Max'], 'Magnitue': data['Magnitue'], 'Srate': data['Srate'], 'Min': data['Min'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)) and ((data['rst_count'] <= 465.5) or (data['rst_count'] == -1)) and ((data['psh_flag_number'] > 0.5) or (data['psh_flag_number'] == -1)) and ((data['Srate'] > 218.09) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'rst_count': data['rst_count'], 'psh_flag_number': data['psh_flag_number'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 70.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] > 60.77) or (data['Duration'] == -1)) and ((data['fin_flag_number'] <= 0.5) or (data['fin_flag_number'] == -1)) and ((data['IAT'] > 83009724.0) or (data['IAT'] == -1)) and ((data['Variance'] <= 0.3) or (data['Variance'] == -1)) and ((data['rst_flag_number'] > 0.5) or (data['rst_flag_number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration'], 'fin_flag_number': data['fin_flag_number'], 'IAT': data['IAT'], 'rst_flag_number': data['rst_flag_number']}
        potential_paths.append([feature_dict, 'Recon', 90.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] > 60.77) or (data['Duration'] == -1)) and ((data['fin_flag_number'] <= 0.5) or (data['fin_flag_number'] == -1)) and ((data['IAT'] > 83009724.0) or (data['IAT'] == -1)) and ((data['Variance'] > 0.3) or (data['Variance'] == -1)) and ((data['fin_count'] <= 0.15) or (data['fin_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration'], 'fin_flag_number': data['fin_flag_number'], 'IAT': data['IAT'], 'fin_count': data['fin_count']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Max'] > 1224.5) or (data['Max'] == -1)) and ((data['Magnitue'] > 49.94) or (data['Magnitue'] == -1)) and ((data['Srate'] > 398.9) or (data['Srate'] == -1)) and ((data['Header_Length'] <= 901472.06) or (data['Header_Length'] == -1)) and ((data['AVG'] <= 1338.72) or (data['AVG'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'Max': data['Max'], 'Magnitue': data['Magnitue'], 'Srate': data['Srate'], 'Header_Length': data['Header_Length'], 'AVG': data['AVG']}
        potential_paths.append([feature_dict, 'Web-Based', 80.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 68.7) or (data['Tot_size'] == -1)) and ((data['Srate'] > 9.22) or (data['Srate'] == -1)) and ((data['Min'] > 47.0) or (data['Min'] == -1)) and ((data['syn_count'] > 1.0) or (data['syn_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate'], 'Min': data['Min'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'Recon', 50.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] > 58.5) or (data['Min'] == -1)) and ((data['rst_count'] <= 0.25) or (data['rst_count'] == -1)) and ((data['Magnitue'] <= 15.1) or (data['Magnitue'] == -1)) and ((data['DNS'] <= 0.5) or (data['DNS'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'rst_count': data['rst_count'], 'Magnitue': data['Magnitue'], 'DNS': data['DNS']}
        potential_paths.append([feature_dict, 'Spoofing', 80.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Max'] > 1224.5) or (data['Max'] == -1)) and ((data['Magnitue'] > 49.94) or (data['Magnitue'] == -1)) and ((data['Srate'] <= 398.9) or (data['Srate'] == -1)) and ((data['Min'] > 1342.0) or (data['Min'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'Max': data['Max'], 'Magnitue': data['Magnitue'], 'Srate': data['Srate'], 'Min': data['Min']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] > 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] > 166729208.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166851008.0) or (data['IAT'] == -1)) and ((data['IAT'] > 166846248.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] <= 7.33) or (data['Number'] == -1)) and ((data['urg_count'] > 0.25) or (data['urg_count'] == -1)) and ((data['fin_count'] > 0.05) or (data['fin_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'urg_count': data['urg_count'], 'fin_count': data['fin_count']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] > 670.22) or (data['Std'] == -1)) and ((data['Tot_sum'] <= 12664.95) or (data['Tot_sum'] == -1)) and ((data['urg_count'] <= 18.05) or (data['urg_count'] == -1)) and ((data['IAT'] > 167249672.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)) and ((data['rst_count'] > 465.5) or (data['rst_count'] == -1)) and ((data['flow_duration'] > 9.13) or (data['flow_duration'] == -1)) and ((data['Srate'] <= 11.33) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'rst_count': data['rst_count'], 'flow_duration': data['flow_duration'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] > 83199244.0) or (data['IAT'] == -1)) and ((data['Variance'] > 0.97) or (data['Variance'] == -1)) and ((data['rst_count'] > 274.95) or (data['rst_count'] == -1)) and ((data['psh_flag_number'] > 0.5) or (data['psh_flag_number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'rst_count': data['rst_count'], 'psh_flag_number': data['psh_flag_number']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 68.7) or (data['Tot_size'] == -1)) and ((data['syn_flag_number'] > 0.5) or (data['syn_flag_number'] == -1)) and ((data['Tot_size'] > 121.15) or (data['Tot_size'] == -1)) and ((data['Tot_size'] <= 153.2) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'syn_flag_number': data['syn_flag_number']}
        potential_paths.append([feature_dict, 'DDoS', 83.33])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] <= 0.5) or (data['HTTP'] == -1)) and ((data['rst_count'] <= 465.5) or (data['rst_count'] == -1)) and ((data['psh_flag_number'] > 0.5) or (data['psh_flag_number'] == -1)) and ((data['Srate'] <= 218.09) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'rst_count': data['rst_count'], 'psh_flag_number': data['psh_flag_number'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Web-Based', 66.67])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 68.7) or (data['Tot_size'] == -1)) and ((data['syn_flag_number'] > 0.5) or (data['syn_flag_number'] == -1)) and ((data['Tot_size'] > 121.15) or (data['Tot_size'] == -1)) and ((data['Tot_size'] > 153.2) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'syn_flag_number': data['syn_flag_number']}
        potential_paths.append([feature_dict, 'DoS', 60.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] <= 670.22) or (data['Std'] == -1)) and ((data['Std'] <= 70.12) or (data['Std'] == -1)) and ((data['Min'] > 59.8) or (data['Min'] == -1)) and ((data['flow_duration'] > 612.57) or (data['flow_duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Min': data['Min'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 68.7) or (data['Tot_size'] == -1)) and ((data['Srate'] <= 9.22) or (data['Srate'] == -1)) and ((data['syn_count'] > 1.19) or (data['syn_count'] == -1)) and ((data['rst_count'] <= 4.57) or (data['rst_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate'], 'syn_count': data['syn_count'], 'rst_count': data['rst_count']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] > 166850792.0) or (data['IAT'] == -1)) and ((data['IAT'] > 167246296.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['Min'] <= 84.4) or (data['Min'] == -1)) and ((data['Number'] <= 7.5) or (data['Number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Min': data['Min'], 'Number': data['Number']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] > 0.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['Min'] > 84.4) or (data['Min'] == -1)) and ((data['urg_count'] > 0.0) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Min': data['Min'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'DDoS', 50.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] > 58.5) or (data['Min'] == -1)) and ((data['rst_count'] > 0.25) or (data['rst_count'] == -1)) and ((data['Header_Length'] <= 66870.45) or (data['Header_Length'] == -1)) and ((data['Radius'] <= 50.4) or (data['Radius'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'rst_count': data['rst_count'], 'Header_Length': data['Header_Length'], 'Radius': data['Radius']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] <= 6.83) or (data['Protocol_Type'] == -1)) and ((data['Header_Length'] > 8176.57) or (data['Header_Length'] == -1)) and ((data['Srate'] <= 232.33) or (data['Srate'] == -1)) and ((data['Std'] > 283.93) or (data['Std'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type'], 'Srate': data['Srate'], 'Std': data['Std']}
        potential_paths.append([feature_dict, 'BenignTraffic', 75.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] > 0.5) or (data['ack_flag_number'] == -1)) and ((data['IAT'] <= 166499168.0) or (data['IAT'] == -1)) and ((data['IAT'] > 83199244.0) or (data['IAT'] == -1)) and ((data['Variance'] <= 0.97) or (data['Variance'] == -1)) and ((data['Magnitue'] > 32.78) or (data['Magnitue'] == -1)) and ((data['Header_Length'] <= 6183.24) or (data['Header_Length'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'Magnitue': data['Magnitue'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] > 670.22) or (data['Std'] == -1)) and ((data['Tot_sum'] > 12664.95) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 94.3) or (data['Tot_size'] == -1)) and ((data['Radius'] > 2461.64) or (data['Radius'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Tot_size': data['Tot_size'], 'Radius': data['Radius']}
        potential_paths.append([feature_dict, 'Web-Based', 75.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] > 7.33) or (data['Number'] == -1)) and ((data['IAT'] > 83033560.0) or (data['IAT'] == -1)) and ((data['Duration'] > 59.44) or (data['Duration'] == -1)) and ((data['Weight'] > 193.08) or (data['Weight'] == -1)) and ((data['rst_count'] > 105.55) or (data['rst_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'IAT': data['IAT'], 'Duration': data['Duration'], 'Weight': data['Weight'], 'rst_count': data['rst_count']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] <= 166850792.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 25548.55) or (data['Header_Length'] == -1)) and ((data['syn_count'] > 0.9) or (data['syn_count'] == -1)) and ((data['urg_count'] > 6.1) or (data['urg_count'] == -1)) and ((data['Magnitue'] <= 11.71) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'syn_count': data['syn_count'], 'urg_count': data['urg_count'], 'Magnitue': data['Magnitue']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] <= 1.5) or (data['Protocol_Type'] == -1)) and ((data['LLC'] <= 0.5) or (data['LLC'] == -1)) and ((data['Srate'] > 0.23) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'LLC': data['LLC'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] > 68.7) or (data['Tot_size'] == -1)) and ((data['syn_flag_number'] > 0.5) or (data['syn_flag_number'] == -1)) and ((data['Tot_size'] <= 121.15) or (data['Tot_size'] == -1)) and ((data['Tot_size'] > 107.36) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'syn_flag_number': data['syn_flag_number']}
        potential_paths.append([feature_dict, 'Recon', 66.67])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] > 60.77) or (data['Duration'] == -1)) and ((data['fin_flag_number'] <= 0.5) or (data['fin_flag_number'] == -1)) and ((data['IAT'] <= 83009724.0) or (data['IAT'] == -1)) and ((data['Weight'] <= 135.2) or (data['Weight'] == -1)) and ((data['Number'] > 6.81) or (data['Number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration'], 'fin_flag_number': data['fin_flag_number'], 'IAT': data['IAT'], 'Weight': data['Weight'], 'Number': data['Number']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] <= 6.83) or (data['Protocol_Type'] == -1)) and ((data['Header_Length'] > 8176.57) or (data['Header_Length'] == -1)) and ((data['Srate'] <= 232.33) or (data['Srate'] == -1)) and ((data['Std'] <= 283.93) or (data['Std'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type'], 'Srate': data['Srate'], 'Std': data['Std']}
        potential_paths.append([feature_dict, 'DoS', 33.33])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] > 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] > 166729208.0) or (data['IAT'] == -1)) and ((data['IAT'] > 166851008.0) or (data['IAT'] == -1)) and ((data['Srate'] <= 81.36) or (data['Srate'] == -1)) and ((data['IAT'] > 167241960.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Max'] > 1224.5) or (data['Max'] == -1)) and ((data['Magnitue'] <= 49.94) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'Max': data['Max'], 'Magnitue': data['Magnitue']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Max'] > 1224.5) or (data['Max'] == -1)) and ((data['Magnitue'] > 49.94) or (data['Magnitue'] == -1)) and ((data['Srate'] > 398.9) or (data['Srate'] == -1)) and ((data['Header_Length'] <= 901472.06) or (data['Header_Length'] == -1)) and ((data['AVG'] > 1338.72) or (data['AVG'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'Max': data['Max'], 'Magnitue': data['Magnitue'], 'Srate': data['Srate'], 'Header_Length': data['Header_Length'], 'AVG': data['AVG']}
        potential_paths.append([feature_dict, 'Spoofing', 66.67])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] > 6.83) or (data['Protocol_Type'] == -1)) and ((data['Variance'] <= 0.2) or (data['Variance'] == -1)) and ((data['Tot_size'] <= 378.72) or (data['Tot_size'] == -1)) and ((data['Number'] <= 7.27) or (data['Number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type'], 'Tot_size': data['Tot_size'], 'Number': data['Number']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] <= 7.33) or (data['Number'] == -1)) and ((data['urg_count'] > 0.25) or (data['urg_count'] == -1)) and ((data['fin_count'] <= 0.05) or (data['fin_count'] == -1)) and ((data['syn_flag_number'] > 0.5) or (data['syn_flag_number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'urg_count': data['urg_count'], 'fin_count': data['fin_count'], 'syn_flag_number': data['syn_flag_number']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 68.7) or (data['Tot_size'] == -1)) and ((data['Srate'] <= 9.22) or (data['Srate'] == -1)) and ((data['syn_count'] <= 1.19) or (data['syn_count'] == -1)) and ((data['Max'] <= 56.21) or (data['Max'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate'], 'syn_count': data['syn_count'], 'Max': data['Max']}
        potential_paths.append([feature_dict, 'DDoS', 50.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 68.7) or (data['Tot_size'] == -1)) and ((data['Srate'] <= 9.22) or (data['Srate'] == -1)) and ((data['syn_count'] > 1.19) or (data['syn_count'] == -1)) and ((data['rst_count'] > 4.57) or (data['rst_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate'], 'syn_count': data['syn_count'], 'rst_count': data['rst_count']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] <= 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] <= 167246344.0) or (data['IAT'] == -1)) and ((data['Duration'] > 239.9) or (data['Duration'] == -1)) and ((data['Protocol_Type'] > 8.75) or (data['Protocol_Type'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Duration': data['Duration'], 'Protocol_Type': data['Protocol_Type']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] > 35.62) or (data['Rate'] == -1)) and ((data['urg_count'] > 163.8) or (data['urg_count'] == -1)) and ((data['IAT'] > 166729208.0) or (data['IAT'] == -1)) and ((data['IAT'] > 166851008.0) or (data['IAT'] == -1)) and ((data['Srate'] <= 81.36) or (data['Srate'] == -1)) and ((data['IAT'] <= 167241960.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'urg_count': data['urg_count'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] > 6.83) or (data['Protocol_Type'] == -1)) and ((data['Variance'] <= 0.2) or (data['Variance'] == -1)) and ((data['Tot_size'] > 378.72) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'Mirai', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] > 6.83) or (data['Protocol_Type'] == -1)) and ((data['Variance'] > 0.2) or (data['Variance'] == -1)) and ((data['Magnitue'] > 26.36) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] > 1.5) or (data['Protocol_Type'] == -1)) and ((data['Srate'] <= 1.44) or (data['Srate'] == -1)) and ((data['Tot_sum'] > 1404.5) or (data['Tot_sum'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Mirai', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] > 1.5) or (data['Protocol_Type'] == -1)) and ((data['Srate'] > 1.44) or (data['Srate'] == -1)) and ((data['Max'] > 362.18) or (data['Max'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'Srate': data['Srate'], 'Max': data['Max']}
        potential_paths.append([feature_dict, 'Mirai', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] <= 1.5) or (data['Protocol_Type'] == -1)) and ((data['LLC'] > 0.5) or (data['LLC'] == -1)) and ((data['Radius'] > 1.72) or (data['Radius'] == -1)) and ((data['Min'] > 54.76) or (data['Min'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'LLC': data['LLC'], 'Radius': data['Radius'], 'Min': data['Min']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Duration'] > 60.77) or (data['Duration'] == -1)) and ((data['fin_flag_number'] <= 0.5) or (data['fin_flag_number'] == -1)) and ((data['IAT'] > 83009724.0) or (data['IAT'] == -1)) and ((data['Variance'] > 0.3) or (data['Variance'] == -1)) and ((data['fin_count'] > 0.15) or (data['fin_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Duration': data['Duration'], 'fin_flag_number': data['fin_flag_number'], 'IAT': data['IAT'], 'fin_count': data['fin_count']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] > 1.5) or (data['Protocol_Type'] == -1)) and ((data['Srate'] <= 1.44) or (data['Srate'] == -1)) and ((data['Tot_sum'] <= 1404.5) or (data['Tot_sum'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] <= 1.5) or (data['Protocol_Type'] == -1)) and ((data['LLC'] <= 0.5) or (data['LLC'] == -1)) and ((data['Srate'] <= 0.23) or (data['Srate'] == -1)) and ((data['Rate'] > 0.14) or (data['Rate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'LLC': data['LLC'], 'Srate': data['Srate'], 'Rate': data['Rate']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] <= 166850792.0) or (data['IAT'] == -1)) and ((data['Header_Length'] <= 25548.55) or (data['Header_Length'] == -1)) and ((data['IAT'] <= 166846200.0) or (data['IAT'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] > 7.33) or (data['Number'] == -1)) and ((data['IAT'] <= 83033560.0) or (data['IAT'] == -1)) and ((data['Tot_size'] <= 50.01) or (data['Tot_size'] == -1)) and ((data['Number'] <= 9.33) or (data['Number'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'IAT': data['IAT'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'DDoS', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] > 0.5) or (data['HTTP'] == -1)) and ((data['AVG'] <= 2934.0) or (data['AVG'] == -1)) and ((data['Srate'] > 2289.03) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'AVG': data['AVG'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] <= 166850792.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 25548.55) or (data['Header_Length'] == -1)) and ((data['syn_count'] <= 0.9) or (data['syn_count'] == -1)) and ((data['Tot_size'] > 88.65) or (data['Tot_size'] == -1)) and ((data['Srate'] <= 30.04) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'syn_count': data['syn_count'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] <= 166850792.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 25548.55) or (data['Header_Length'] == -1)) and ((data['syn_count'] <= 0.9) or (data['syn_count'] == -1)) and ((data['Tot_size'] > 88.65) or (data['Tot_size'] == -1)) and ((data['Srate'] > 30.04) or (data['Srate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'syn_count': data['syn_count'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] <= 166850792.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 25548.55) or (data['Header_Length'] == -1)) and ((data['syn_count'] > 0.9) or (data['syn_count'] == -1)) and ((data['urg_count'] <= 6.1) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'syn_count': data['syn_count'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] <= 1094.35) or (data['Tot_sum'] == -1)) and ((data['IAT'] <= 166850792.0) or (data['IAT'] == -1)) and ((data['Header_Length'] > 25548.55) or (data['Header_Length'] == -1)) and ((data['syn_count'] > 0.9) or (data['syn_count'] == -1)) and ((data['urg_count'] > 6.1) or (data['urg_count'] == -1)) and ((data['Magnitue'] > 11.71) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'syn_count': data['syn_count'], 'urg_count': data['urg_count'], 'Magnitue': data['Magnitue']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] <= 0.5) or (data['HTTPS'] == -1)) and ((data['Min'] > 58.5) or (data['Min'] == -1)) and ((data['rst_count'] <= 0.25) or (data['rst_count'] == -1)) and ((data['Magnitue'] <= 15.1) or (data['Magnitue'] == -1)) and ((data['DNS'] > 0.5) or (data['DNS'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Min': data['Min'], 'rst_count': data['rst_count'], 'Magnitue': data['Magnitue'], 'DNS': data['DNS']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] <= 166602848.0) or (data['IAT'] == -1)) and ((data['IAT'] <= 166551400.0) or (data['IAT'] == -1)) and ((data['ack_flag_number'] <= 0.5) or (data['ack_flag_number'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['Tot_size'] <= 68.7) or (data['Tot_size'] == -1)) and ((data['Srate'] > 9.22) or (data['Srate'] == -1)) and ((data['Min'] <= 47.0) or (data['Min'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'ack_flag_number': data['ack_flag_number'], 'TCP': data['TCP'], 'Tot_size': data['Tot_size'], 'Srate': data['Srate'], 'Min': data['Min']}
        potential_paths.append([feature_dict, 'Brute_Force', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] > 891.1) or (data['urg_count'] == -1)) and ((data['Min'] <= 1359.2) or (data['Min'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'Min': data['Min']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] > 0.5) or (data['TCP'] == -1)) and ((data['urg_count'] <= 891.1) or (data['urg_count'] == -1)) and ((data['HTTP'] > 0.5) or (data['HTTP'] == -1)) and ((data['AVG'] > 2934.0) or (data['AVG'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'urg_count': data['urg_count'], 'HTTP': data['HTTP'], 'AVG': data['AVG']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 898.52) or (data['Tot_size'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Max'] > 1224.5) or (data['Max'] == -1)) and ((data['Magnitue'] > 49.94) or (data['Magnitue'] == -1)) and ((data['Srate'] <= 398.9) or (data['Srate'] == -1)) and ((data['Min'] <= 1342.0) or (data['Min'] == -1)) and ((data['flow_duration'] <= 0.57) or (data['flow_duration'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'TCP': data['TCP'], 'Max': data['Max'], 'Magnitue': data['Magnitue'], 'Srate': data['Srate'], 'Min': data['Min'], 'flow_duration': data['flow_duration']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] <= 11.42) or (data['Magnitue'] == -1)) and ((data['Number'] > 7.33) or (data['Number'] == -1)) and ((data['IAT'] > 83033560.0) or (data['IAT'] == -1)) and ((data['Duration'] <= 59.44) or (data['Duration'] == -1)) and ((data['urg_count'] > 17.6) or (data['urg_count'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Number': data['Number'], 'IAT': data['IAT'], 'Duration': data['Duration'], 'urg_count': data['urg_count']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] <= 898.52) or (data['Tot_size'] == -1)) and ((data['Tot_sum'] > 3874.0) or (data['Tot_sum'] == -1)) and ((data['Covariance'] > 661932.61) or (data['Covariance'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size'], 'Covariance': data['Covariance']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] <= 898.52) or (data['Tot_size'] == -1)) and ((data['Tot_sum'] <= 3874.0) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] > 425.04) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'Mirai', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] > 3517.28) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] <= 898.52) or (data['Tot_size'] == -1)) and ((data['Tot_sum'] <= 3874.0) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] <= 425.04) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'DoS', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] > 16.52) or (data['Magnitue'] == -1)) and ((data['Protocol_Type'] <= 6.83) or (data['Protocol_Type'] == -1)) and ((data['Header_Length'] > 8176.57) or (data['Header_Length'] == -1)) and ((data['Srate'] > 232.33) or (data['Srate'] == -1)) and ((data['Tot_size'] <= 354.9) or (data['Tot_size'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'Protocol_Type': data['Protocol_Type'], 'Srate': data['Srate'], 'Tot_size': data['Tot_size']}
        potential_paths.append([feature_dict, 'Web-Based', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] > 670.22) or (data['Std'] == -1)) and ((data['Tot_sum'] > 12664.95) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] <= 94.3) or (data['Tot_size'] == -1)) and ((data['Magnitue'] <= 47.94) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Tot_size': data['Tot_size'], 'Magnitue': data['Magnitue']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    if ((data['Variance'] > 0.39) or (data['Variance'] == -1)) and ((data['IAT'] > 166602848.0) or (data['IAT'] == -1)) and ((data['Tot_sum'] > 1094.35) or (data['Tot_sum'] == -1)) and ((data['Rate'] <= 35.62) or (data['Rate'] == -1)) and ((data['HTTPS'] > 0.5) or (data['HTTPS'] == -1)) and ((data['Std'] > 670.22) or (data['Std'] == -1)) and ((data['Tot_sum'] > 12664.95) or (data['Tot_sum'] == -1)) and ((data['Tot_size'] <= 94.3) or (data['Tot_size'] == -1)) and ((data['Magnitue'] > 47.94) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'IAT': data['IAT'], 'Tot_sum': data['Tot_sum'], 'Rate': data['Rate'], 'HTTPS': data['HTTPS'], 'Std': data['Std'], 'Tot_size': data['Tot_size'], 'Magnitue': data['Magnitue']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['Srate'] > 364.06) or (data['Srate'] == -1)) and ((data['AVG'] <= 65.98) or (data['AVG'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'Srate': data['Srate'], 'AVG': data['AVG']}
        potential_paths.append([feature_dict, 'Recon', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] > 79.93) or (data['Header_Length'] == -1)) and ((data['Magnitue'] > 11.42) or (data['Magnitue'] == -1)) and ((data['Magnitue'] <= 16.52) or (data['Magnitue'] == -1)) and ((data['IAT'] <= 0.0) or (data['IAT'] == -1)) and ((data['Srate'] <= 364.06) or (data['Srate'] == -1)) and ((data['syn_count'] <= 0.1) or (data['syn_count'] == -1)) and ((data['Magnitue'] <= 11.48) or (data['Magnitue'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'Magnitue': data['Magnitue'], 'IAT': data['IAT'], 'Srate': data['Srate'], 'syn_count': data['syn_count']}
        potential_paths.append([feature_dict, 'BenignTraffic', 100.0])
    if ((data['Variance'] <= 0.39) or (data['Variance'] == -1)) and ((data['Tot_sum'] <= 3517.28) or (data['Tot_sum'] == -1)) and ((data['Header_Length'] <= 79.93) or (data['Header_Length'] == -1)) and ((data['TCP'] <= 0.5) or (data['TCP'] == -1)) and ((data['Protocol_Type'] <= 1.5) or (data['Protocol_Type'] == -1)) and ((data['LLC'] <= 0.5) or (data['LLC'] == -1)) and ((data['Srate'] <= 0.23) or (data['Srate'] == -1)) and ((data['Rate'] <= 0.14) or (data['Rate'] == -1)):
        feature_dict = {'Variance': data['Variance'], 'Tot_sum': data['Tot_sum'], 'Header_Length': data['Header_Length'], 'TCP': data['TCP'], 'Protocol_Type': data['Protocol_Type'], 'LLC': data['LLC'], 'Srate': data['Srate'], 'Rate': data['Rate']}
        potential_paths.append([feature_dict, 'Spoofing', 100.0])
    all_entries_res.append(potential_paths)
    return None


# In[11]:


for index, row in df.iterrows():
    selected_features = random.sample(all_features, 1)

    for feature in selected_features:
        df.at[index, feature] = -1
    if df.at[index, "fin_flag_number"] == -1:
        df.at[index, "fin_count"] = -1
    if df.at[index, "syn_flag_number"] == -1:
        df.at[index, "syn_count"] = -1
    if df.at[index, "rst_flag_number"] == -1:
        df.at[index, "rst_count"] = -1
    if df.at[index, "ack_flag_number"] == -1:
        df.at[index, "ack_count"] = -1


# In[12]:


df.head()


# In[13]:


df.to_csv('../missing_feature/1_missing/dt_2_1missing_features.csv', index=False)


# In[14]:


all_entries_res = []


# In[15]:


df.apply(lambda row: classify(row), axis=1)


# In[16]:


count = 1
for sublist in all_entries_res:
    for list in sublist:
        entry = list[0]
        # print(str(entry) + "  " + str(list[1]) + "   " + str(list[2]))
        if all(value == -1 for value in entry.values()):
            print("All values in this dictionary are -1.")
            print(count)
    count +=1
    # print("\n\n")


# In[17]:


print(len(all_entries_res))


# In[18]:


for sublist in all_entries_res:
    # Check if the sublist has at least two elements
    if len(sublist) >= 2:
        # Check if all lists in the sublist are the same (some cases use the same features set to determine and result are the same, however the threshold values could be different. But
        # it looks use the same paths, but indeed it is not)
        if all(sublist[0] == lst for lst in sublist):
            print("All lists in this sublist are the same:", sublist)


# In[19]:


#used when value is zero
feature_descriptions_zero = {
    'ts': "Timestamp",
    'flow_duration': "The Duration of the packet's flow",
    'Header_Length': "Packet header length",
    'Protocol_Type': "Protocol type",
    'Duration': "Time-to-Live",
    'Rate': "Rate of packet transmission",
    'Srate': "Rate of outbound packets transmission",
    'Drate': "Rate of inbound packets transmission",
    'fin_flag_number': "Count of FIN flags (which signal the end of data transmission)",
    'syn_flag_number': "Count of SYN flags (indicating the initiation of a TCP three-way handshake)",
    'rst_flag_number': "Count of RST flags (used for resetting connections)",
    'psh_flag_number': "Count of PSH flags (instructing to push buffered data to the receiving application)",
    'ack_flag_number': "Count of ACK flags (used to acknowledge packet receipts)",
    'ece_flag_number': "Count of ECE flags (indicating network congestion)",
    'cwr_flag_number': "Count of CWR flags (signaling reduced transmission rate due to congestion notification)",
    'ack_count': "Number of packets with an ACK flag",
    'syn_count': "Number of packets with a SYN flag",
    'fin_count': "Number of packets with a FIN flag",
    'urg_count': "Number of packets with an URG flag",
    'rst_count': "Number of packets with an RST flag",
    'HTTP': "Application layer protocol is HTTP",
    'HTTPS': "Application layer protocol is HTTPS",
    'DNS': "Application layer protocol is DNS",
    'Telnet': "Application layer protocol is Telnet",
    'SMTP': "Application layer protocol is SMTP",
    'SSH': "Application layer protocol is SSH",
    'IRC': "Application layer protocol is IRC",
    'TCP': "Transport layer protocol is TCP",
    'UDP': "Transport layer protocol is UDP",
    'DHCP': "Application layer protocol is DHCP",
    'ARP': "Link layer protocol is ARP",
    'ICMP': "Network layer protocol is ICMP",
    'IPv': "Network layer protocol is IP",
    'LLC': "Link layer protocol is LLC",
    'Tot_sum': "Total sum of packets lengths",
    'Min': "Minimum packet length in the flow",
    'Max': "Maximum packet length in the flow",
    'AVG': "Average packet length in the flow",
    'Std': "Standard deviation of packet length",
    'Tot_size': "Packet's length",
    'IAT': "The time difference between two consecutive packets",
    'Number': "The total number of packets",
    'Magnitue': "Magnitude (calculated as the mean of the average lengths of incoming and outgoing packets in the flow)",
    'Radius': "Radius (calculated as the averaged variances of packet lengths for incoming and outgoing packets)",
    'Covariance': "Covariance (coveriance of the lengths of incoming and outgoing packets)",
    'Variance': "Variance (calculated as the ratio of variances in packet lengths between incoming and outgoing packets)",
    'Weight': "Weight (calculated as the product of the counts of incoming and outgoing packets)"
}

feature_descriptions = {
    'ts': "Timestamp",
    'flow_duration': "The Duration of the packet's flow",
    'Header_Length': "On a scale from Level 1 to Level 11, Packet header length",
    'Protocol_Type': "Protocol type",
    'Duration': "Time-to-Live",
    'Rate': "Rate of packet transmission",
    'Srate': "On a scale from Level 1 to Level 14, rate of outbound packets transmission",
    'Drate': "Rate of inbound packets transmission",
    'fin_flag_number': "Count of FIN flags (which signal the end of data transmission)",
    'syn_flag_number': "Count of SYN flags (indicating the initiation of a TCP three-way handshake)",
    'rst_flag_number': "Count of RST flags (used for resetting connections)",
    'psh_flag_number': "Count of PSH flags (instructing to push buffered data to the receiving application)",
    'ack_flag_number': "Count of ACK flags (used to acknowledge packet receipts)",
    'ece_flag_number': "Count of ECE flags (indicating network congestion)",
    'cwr_flag_number': "Count of CWR flags (signaling reduced transmission rate due to congestion notification)",
    'ack_count': "Number of packets with an ACK flag",
    'syn_count': "Number of packets with a SYN flag",
    'fin_count': "Number of packets with a FIN flag",
    'urg_count': "On a scale from Level 1 to Level 11, number of packets with an URG flag",
    'rst_count': "Number of packets with an RST flag",
    'HTTP': "Application layer protocol is HTTP",
    'HTTPS': "Application layer protocol is HTTPS",
    'DNS': "Application layer protocol is DNS",
    'Telnet': "Application layer protocol is Telnet",
    'SMTP': "Application layer protocol is SMTP",
    'SSH': "Application layer protocol is SSH",
    'IRC': "Application layer protocol is IRC",
    'TCP': "Transport layer protocol is TCP",
    'UDP': "Transport layer protocol is UDP",
    'DHCP': "Application layer protocol is DHCP",
    'ARP': "Link layer protocol is ARP",
    'ICMP': "Network layer protocol is ICMP",
    'IPv': "Network layer protocol is IP",
    'LLC': "Link layer protocol is LLC",
    'Tot_sum': "On a scale from Level 1 to Level 9, total sum of packets lengths",
    'Min': "On a scale from Level 1 to Level 9, Minimum packet length in the flow",
    'Max': "Maximum packet length in the flow",
    'AVG': "Average packet length in the flow",
    'Std': "Standard deviation of packet length",
    'Tot_size': "On a scale from Level 1 to Level 15, Packet's length",
    'IAT': "The time difference between two consecutive packets",
    'Number': "The total number of packets",
    'Magnitue': "On a scale from Level 1 to Level 10, Magnitude (calculated as the mean of the average lengths of incoming and outgoing packets in the flow)",
    'Radius': "Radius (calculated as the averaged variances of packet lengths for incoming and outgoing packets)",
    'Covariance': "Covariance (coveriance of the lengths of incoming and outgoing packets)",
    'Variance': "Variance (calculated as the ratio of variances in packet lengths between incoming and outgoing packets)",
    'Weight': "Weight (calculated as the product of the counts of incoming and outgoing packets)"
}


# In[20]:


layer_features_unknown = {
    'HTTP': "Application layer protocol is unknown",
    'HTTPS': "Application layer protocol is unknown",
    'DNS': "Application layer protocol is unknown",
    'Telnet': "Application layer protocol is unknown",
    'SMTP': "Application layer protocol is unknown",
    'SSH': "Application layer protocol is unknown",
    'IRC': "Application layer protocol is unknown",
    'TCP': "Transport layer protocol is unknown",
    'UDP': "Transport layer protocol is unknown",
    'DHCP': "Application layer protocol is unknown",
    'ARP': "Link layer protocol is unknown",
    'ICMP': "Network layer protocol is unknown",
    'IPv': "Network layer protocol is unknown",
    'LLC': "Link layer protocol is unknown",
}


# In[21]:


def create_description(row):
    descriptions = []
    # for numerical feature
    for feature in numerical_features:
        value = row.get(feature)
        if pd.notnull(value):  # Check if the feature is not NaN
            if value == "unknown":
                descriptions.append(f"{feature_descriptions_zero.get(feature, feature)} is {value}.")
            elif value == "zero":
                descriptions.append(f"{feature_descriptions_zero.get(feature, feature)} is {value}.")
            else:
                descriptions.append(f"{feature_descriptions.get(feature, feature)} is {value}.")

    # flag
    for feature in flag_features:
        if row.get(feature) == -1:
            descriptions.append(f"{layer_features_unknown.get(feature, feature)}.")
        elif row.get(feature) == 1:
            protocol_name = ' '.join(feature.split('_')).capitalize()
            descriptions.append(f"{feature_descriptions.get(feature, feature)}.")

    if pd.notnull(row.get("psh_flag_number")):
        value = row.get("psh_flag_number")
        if value == -1:
            descriptions.append("The existance of psh(push) flag is unknown")
        elif value == 1:
            descriptions.append("The psh(push) flag exists in this traffic")

    if pd.notnull(row.get("rst_flag_number")):
        value = row.get("rst_flag_number")
        rst_count = row.get("rst_count")
        if value == -1:
            descriptions.append("The existance of rst(reset) flag is unknown")
        elif value == 1 and rst_count != "zero":
            descriptions.append("The rst(reset) flag exists in this traffic")

    if pd.notnull(row.get("ack_flag_number")):
        value = row.get("ack_flag_number")
        ack_count = row.get("ack_count")
        if value == -1:
            descriptions.append("The existance of ack(Acknowledgment) flag is unknown")
        elif value == 1 and ack_count != "zero":
            descriptions.append("The ack(Acknowledgment) flag exists in this traffic")

    if pd.notnull(row.get("syn_flag_number")):
        value = row.get("syn_flag_number")
        syn_count = row.get("syn_count")
        if value == -1:
            descriptions.append("The existance of syn(Synchronize) flag is unknown")
        elif value == 1 and syn_count != "zero":
            descriptions.append("The syn(Synchronize) flag exists in this traffic")

    if pd.notnull(row.get("fin_flag_number")):
        value = row.get("fin_flag_number")
        fin_count = row.get("fin_count")
        if value == -1:
            descriptions.append("The existance of fin(Finish) flag is unknown")
        elif value == 1 and fin_count != "zero":
            descriptions.append("The fin(Finish) flag exists in this traffic")

    return ' '.join(descriptions)


# In[22]:


def categorize_variance(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.2:
        return 'extremely low'
    elif value <= 0.3:
        return 'low'
    elif value <= 0.39:
        return 'midly low'
    elif value <= 0.91:
        return 'midly high'
    elif value <= 0.97:
        return 'high'
    else:
        return 'extremely high'

def categorize_tot_sum(value):
    if value == 0.0:
        return 'zero'
    elif value <= 936.3:
        return 'level 1'
    elif value <= 1094.35:
        return 'level 2'
    elif value <= 1252.5:
        return 'level 3'
    elif value <= 1404.5:
        return 'level 4'
    elif value <= 3517.28:
        return 'level 5'
    elif value <= 3874.0:
        return 'level 6'
    elif value <= 4667.86:
        return 'level 7'
    elif value <= 12664.95:
        return 'level 8'
    else:
        return 'level 9'

def categorize_header_length(value):
    if value == 0.0:
        return 'zero'
    elif value <= 79.93:
        return 'level 1'
    elif value <= 6183.24:
        return 'level 2'
    elif value <= 8176.57:
        return 'level 3'
    elif value <= 25548.55:
        return 'level 4'
    elif value <= 50502.1:
        return 'level 5'
    elif value <= 59558.6:
        return 'level 6'
    elif value <= 66870.45:
        return 'level 7'
    elif value <= 114323.2:
        return 'level 8'
    elif value <= 164437.34:
        return 'level 9'
    elif value <= 901472.06:
        return 'level 10'
    else:
        return 'level 11'

def categorize_srate(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.23:
        return 'level 1'
    elif value <= 1.44:
        return 'level 2'
    elif value <= 9.22:
        return 'level 3'
    elif value <= 11.33:
        return 'level 4'
    elif value <= 22.41:
        return 'level 5'
    elif value <= 30.04:
        return 'level 6'
    elif value <= 81.36:
        return 'level 7'
    elif value <= 218.09:
        return 'level 8'
    elif value <= 232.33:
        return 'level 9'
    elif value <= 364.06:
        return 'level 10'
    elif value <= 398.9:
        return 'level 11'
    elif value <= 742.53:
        return 'level 12'
    elif value <= 2289.03:
        return 'level 13'
    else:
        return 'level 14'

def categorize_rate(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.14:
        return 'low'
    elif value <= 2.25:
        return 'mildly low'
    elif value <= 35.62:
        return 'mildly high'
    else:
        return 'high'

def categorize_radius(value):
    if value == 0.0:
        return 'zero'
    elif value <= 1.72:
        return 'low'
    elif value <= 50.4:
        return 'mildly low'
    elif value <= 95.15:
        return 'medium'
    elif value <= 2461.64:
        return 'mildly high'
    else:
        return 'high'

def categorize_min(value):
    if value == 0.0:
        return 'zero'
    elif value <= 47.0:
        return 'level 1'
    elif value <= 54.76:
        return 'level 2'
    elif value <= 58.5:
        return 'level 3'
    elif value <= 59.8:
        return 'level 4'
    elif value <= 71.4:
        return 'level 5'
    elif value <= 84.4:
        return 'level 6'
    elif value <= 1342.0:
        return 'level 7'
    elif value <= 1359.2:
        return 'level 8'
    else:
        return 'level 9'

def categorize_max(value):
    if value == 0.0:
        return 'zero'
    elif value <= 56.21:
        return 'low'
    elif value <= 362.18:
        return 'mildly low'
    elif value <= 1224.5:
        return 'medium'
    elif value <= 2938.0:
        return 'mildly high'
    else:
        return 'high'

def categorize_duration(value):
    if value == 0.0:
        return 'zero'
    elif value <= 34.8:
        return 'low'
    elif value <= 59.44:
        return 'mildly low'
    elif value <= 60.77:
        return 'medium'
    elif value <= 239.9:
        return 'mildly high'
    else:
        return 'high'

def categorize_weight(value):
    if value == 0.0:
        return 'zero'
    elif value <= 135.2:
        return 'low'
    elif value <= 141.55:
        return 'mildly low'
    elif value <= 193.08:
        return 'mildly high'
    else:
        return 'high'

def categorize_number(value):
    if value == 0.0:
        return 'zero'
    elif value <= 6.81:
        return 'extremely low'
    elif value <= 7.15:
        return 'low'
    elif value <= 7.27:
        return 'mildly low'
    elif value <= 7.33:
        return 'medium'
    elif value <= 7.5:
        return 'mildly high'
    elif value <= 9.33:
        return 'high'
    else:
        return 'extremely high'

def categorize_fin_count(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.05:
        return 'low'
    elif value <= 0.15:
        return 'mildly low'
    elif value <= 0.49:
        return 'mildly high'
    else:
        return 'high'

def categorize_magnitude(value):
    if value == 0.0:
        return 'zero'
    elif value <= 11.42:
        return 'level 1'
    elif value <= 11.48:
        return 'level 2'
    elif value <= 11.71:
        return 'level 3'
    elif value <= 15.1:
        return 'level 4'
    elif value <= 16.52:
        return 'level 5'
    elif value <= 26.36:
        return 'level 6'
    elif value <= 32.78:
        return 'level 7'
    elif value <= 47.94:
        return 'level 8'
    elif value <= 49.94:
        return 'level 9'
    else:
        return 'level 10'

def categorize_urg_count(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.25:
        return 'level 1'
    elif value <= 0.55:
        return 'level 2'
    elif value <= 6.1:
        return 'level 3'
    elif value <= 17.6:
        return 'level 4'
    elif value <= 18.05:
        return 'level 5'
    elif value <= 20.65:
        return 'level 6'
    elif value <= 51.05:
        return 'level 7'
    elif value <= 163.8:
        return 'level 8'
    elif value <= 179.1:
        return 'level 9'
    elif value <= 891.1:
        return 'level 10'
    else:
        return 'level 11'

def categorize_syn_count(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.05:
        return 'extremely low'
    elif value <= 0.1:
        return 'low'
    elif value <= 0.9:
        return 'mildly low'
    elif value <= 1.0:
        return 'medium'
    elif value <= 1.19:
        return 'mildly high'
    elif value <= 1.3:
        return 'high'
    else:
        return 'extremely high'

def categorize_tot_size(value):
    if value == 0.0:
        return 'zero'
    elif value <= 50.01:
        return 'level 1'
    elif value <= 68.7:
        return 'level 2'
    elif value <= 88.65:
        return 'level 3'
    elif value <= 94.3:
        return 'level 4'
    elif value <= 107.36:
        return 'level 5'
    elif value <= 121.15:
        return 'level 6'
    elif value <= 153.2:
        return 'level 7'
    elif value <= 286.65:
        return 'level 8'
    elif value <= 354.9:
        return 'level 9'
    elif value <= 378.72:
        return 'level 10'
    elif value <= 417.53:
        return 'level 11'
    elif value <= 425.04:
        return 'level 12'
    elif value <= 898.52:
        return 'level 13'
    elif value <= 1599.65:
        return 'level 14'
    else:
        return 'level 15'

def categorize_rst_count(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.25:
        return 'extremely low'
    elif value <= 4.57:
        return 'low'
    elif value <= 105.55:
        return 'mildly low'
    elif value <= 274.95:
        return 'mildly high'
    elif value <= 465.5:
        return 'high'
    else:
        return 'extremely high'

def categorize_avg(value):
    if value == 0.0:
        return 'zero'
    elif value <= 65.98:
        return 'low'
    elif value <= 1338.72:
        return 'mildly low'
    elif value <= 2934.0:
        return 'mildly high'
    else:
        return 'high'

def categorize_ack_count(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.3:
        return 'low'
    else:
        return 'high'

def categorize_std(value):
    if value == 0.0:
        return 'zero'
    elif value <= 70.12:
        return 'low'
    elif value <= 283.93:
        return 'mildly low'
    elif value <= 670.22:
        return 'mildly high'
    else:
        return 'high'

def categorize_covariance(value):
    if value == 0.0:
        return 'zero'
    elif value <= 209448.2:
        return 'low'
    elif value <= 661932.61:
        return 'medium'
    else:
        return 'high'

def categorize_flow_duration(value):
    if value == 0.0:
        return 'zero'
    elif value <= 0.57:
        return 'extremely low'
    elif value <= 1.56:
        return 'low'
    elif value <= 9.13:
        return 'mildly low'
    elif value <= 12.26:
        return 'medium'
    elif value <= 74.14:
        return 'mildly high'
    elif value <= 612.57:
        return 'high'
    else:
        return 'extremely high'

def categorize_iat(value):
    if value == 0.0:
        return 'zero'
    if value <= 83199244.0:
        return 'extremely low'
    if value <= 166551400.0:
        return 'low'
    if value <= 166846200.0:
        return 'midly low'
    if value <= 166850792.0:
        return 'medium'
    if value <= 167246296.0:
        return 'midly high'
    if value <= 167249672.0:
        return 'high' 
    else:
        return 'extremely high'


# In[23]:


def serialize_prediction_path(dict):
    if 'Variance' in dict:
        if dict['Variance'] == -1:
            dict['Variance'] = "unknown"
        else:
            dict['Variance'] = categorize_variance(dict['Variance'])

    if 'Tot_sum' in dict:
        if dict['Tot_sum'] == -1:
            dict['Tot_sum'] = "unknown"
        else:
            dict['Tot_sum'] = categorize_tot_sum(dict['Tot_sum'])

    if 'Header_Length' in dict:
        if dict['Header_Length'] == -1:
            dict['Header_Length'] = "unknown"
        else:
            dict['Header_Length'] = categorize_header_length(dict['Header_Length'])

    if 'Srate' in dict:
        if dict['Srate'] == -1:
            dict['Srate'] = "unknown"
        else:
            dict['Srate'] = categorize_srate(dict['Srate'])

    if 'Rate' in dict:
        if dict['Rate'] == -1:
            dict['Rate'] = "unknown"
        else:
            dict['Rate'] = categorize_rate(dict['Rate'])

    if 'Radius' in dict:
        if dict['Radius'] == -1:
            dict['Radius'] = "unknown"
        else:
            dict['Radius'] = categorize_radius(dict['Radius'])

    if 'Min' in dict:
        if dict['Min'] == -1:
            dict['Min'] = "unknown"
        else:
            dict['Min'] = categorize_min(dict['Min'])

    if 'Max' in dict:
        if dict['Max'] == -1:
            dict['Max'] = "unknown"
        else:
            dict['Max'] = categorize_max(dict['Max'])

    if 'Duration' in dict:
        if dict['Duration'] == -1:
            dict['Duration'] = "unknown"
        else:
            dict['Duration'] = categorize_duration(dict['Duration'])

    if 'IAT' in dict:
        if dict['IAT'] == -1:
            dict['IAT'] = "unknown"
        else:
            dict['IAT'] = categorize_iat(dict['IAT'])

    if 'Weight' in dict:
        if dict['Weight'] == -1:
            dict['Weight'] = "unknown"
        else:
            dict['Weight'] = categorize_weight(dict['Weight'])

    if 'Number' in dict:
        if dict['Number'] == -1:
            dict['Number'] = "unknown"
        else:
            dict['Number'] = categorize_number(dict['Number'])

    if 'fin_count' in dict:
        if dict['fin_count'] == -1:
            dict['fin_count'] = "unknown"
        else:
            dict['fin_count'] = categorize_fin_count(dict['fin_count'])

    if 'Magnitue' in dict:
        if dict['Magnitue'] == -1:
            dict['Magnitue'] = "unknown"
        else:
            dict['Magnitue'] = categorize_magnitude(dict['Magnitue'])

    if 'urg_count' in dict:
        if dict['urg_count'] == -1:
            dict['urg_count'] = "unknown"
        else:
            dict['urg_count'] = categorize_urg_count(dict['urg_count'])

    if 'syn_count' in dict:
        if dict['syn_count'] == -1:
            dict['syn_count'] = "unknown"
        else:
            dict['syn_count'] = categorize_syn_count(dict['syn_count'])

    if 'Tot_size' in dict:
        if dict['Tot_size'] == -1:
            dict['Tot_size'] = "unknown"
        else:
            dict['Tot_size'] = categorize_tot_size(dict['Tot_size'])

    if 'rst_count' in dict:
        if dict['rst_count'] == -1:
            dict['rst_count'] = "unknown"
        else:
            dict['rst_count'] = categorize_rst_count(dict['rst_count'])

    if 'AVG' in dict:
        if dict['AVG'] == -1:
            dict['AVG'] = "unknown"
        else:
            dict['AVG'] = categorize_avg(dict['AVG'])

    if 'ack_count' in dict:
        if dict['ack_count'] == -1:
            dict['ack_count'] = "unknown"
        else:
            dict['ack_count'] = categorize_ack_count(dict['ack_count'])

    if 'Std' in dict:
        if dict['Std'] == -1:
            dict['Std'] = "unknown"
        else:
            dict['Std'] = categorize_std(dict['Std'])

    if 'Covariance' in dict:
        if dict['Covariance'] == -1:
            dict['Covariance'] = "unknown"
        else:
            dict['Covariance'] = categorize_covariance(dict['Covariance'])

    if 'flow_duration' in dict:
        if dict['flow_duration'] == -1:
            dict['flow_duration'] = "unknown"
        else:
            dict['flow_duration'] = categorize_flow_duration(dict['flow_duration'])

    if 'Protocol_Type' in dict:
        dict.pop('Protocol_Type')

    return create_description(dict)


# In[24]:


for sublist in all_entries_res:
    for list in sublist:
        description = serialize_prediction_path(list[0])
        list.append(description)
        entry = list[0]
        print(str(entry) + "  " + str(list[1]) + "   " + str(list[2]) + "   " + str(list[3]))
        if all(value == -1 for value in entry.values()):
            print("All values in this dictionary are -1.")
    print("\n\n")


# In[25]:


final_list = []


# In[26]:


len_list = []


# In[27]:


with open('C:\\Users\\khush\\sem_2\\RA-2026\\CIC_RF_LLM\\Code_Base\\Missing_features\\Part1(Decision trees training + Path Extraction+Serialization)\\prob_files\\prob_2_5000.json', 'r') as f:
    prob_dict = json.load(f)


# In[28]:


idx = 0


# In[29]:


print(len(all_entries_res))


# In[30]:


print(all_entries_res[0])


# In[31]:


for sublist in all_entries_res:
    #correct_label = sublist_1[0][1]
    correct_label = df.iloc[idx]["label"]
    idx += 1
    all_paths = []
    for list in sublist:
        all_unknown = False
        prob = None
        if len(sublist) > 1:
            prob = None
            #print(prob)
        if all(value == 'unknown' for value in list[0].values()):
            all_unknown = True
            print(str(idx) + str(list[0]))
        path = [list[0], list[3], list[1], all_unknown]
        if (all_unknown == False):
            all_paths.append(path)
    final_list.append([correct_label, all_paths, prob])


# In[32]:


with open('../missing_feature/1_missing/dt_2_1_missing.json', 'w') as file:
    # Serialize list to JSON with indentation and write it to the file
    json.dump(final_list, file, indent=4)


# In[33]:


print(all_entries_res[2454])


# In[ ]:




