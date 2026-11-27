#Target Lables:(MQTT_Publish, Thing_Speak, Wipro_bulb, ARP_poisioning, DDOS_Slowloris, DOS_SYN_Hping, Metasploit_Brute_Force_SSH, NMAP_FIN_SCAN, NMAP_OS_DETECTION, NMAP_TCP_scan, NMAP_UDP_SCAN, NMAP_XMAS_TREE_SCAN):
def predict(id_orig_p, id_resp_p, proto, service, flow_duration, fwd_pkts_tot, bwd_pkts_tot, fwd_data_pkts_tot, bwd_data_pkts_tot, fwd_pkts_per_sec, bwd_pkts_per_sec, flow_pkts_per_sec, down_up_ratio, fwd_header_size_tot, fwd_header_size_min, fwd_header_size_max, bwd_header_size_tot, bwd_header_size_min, bwd_header_size_max, flow_FIN_flag_count, flow_SYN_flag_count, flow_RST_flag_count, fwd_PSH_flag_count, bwd_PSH_flag_count, flow_ACK_flag_count, fwd_URG_flag_count, bwd_URG_flag_count, flow_CWR_flag_count, flow_ECE_flag_count, fwd_pkts_payload_min, fwd_pkts_payload_max, fwd_pkts_payload_tot, fwd_pkts_payload_avg, fwd_pkts_payload_std, bwd_pkts_payload_min, bwd_pkts_payload_max, bwd_pkts_payload_tot, bwd_pkts_payload_avg, bwd_pkts_payload_std, flow_pkts_payload_min, flow_pkts_payload_max, flow_pkts_payload_tot, flow_pkts_payload_avg, flow_pkts_payload_std, fwd_iat_min, fwd_iat_max, fwd_iat_tot, fwd_iat_avg, fwd_iat_std, bwd_iat_min, bwd_iat_max, bwd_iat_tot, bwd_iat_avg, bwd_iat_std, flow_iat_min, flow_iat_max, flow_iat_tot, flow_iat_avg, flow_iat_std, payload_bytes_per_second, fwd_subflow_pkts, bwd_subflow_pkts, fwd_subflow_bytes, bwd_subflow_bytes, fwd_bulk_bytes, bwd_bulk_bytes, fwd_bulk_packets, bwd_bulk_packets, fwd_bulk_rate, bwd_bulk_rate, active_min, active_max, active_tot, active_avg, active_std, idle_min, idle_max, idle_tot, idle_avg, idle_std, fwd_init_window_size, bwd_init_window_size, fwd_last_window_size):
    dict = {}
    threshholds = []
    if service <= 0.5:
        dict['service'] = service
        threshholds.append(['service', '<=', 0.5])
        if flow_pkts_payload_max <= 114.5:
            dict['flow_pkts_payload_max'] = flow_pkts_payload_max
            threshholds.append(['flow_pkts_payload_max', '<=', 114.5])
            if active_avg <= 0.48:
                dict['active_avg'] = active_avg
                threshholds.append(['active_avg', '<=', 0.48])
                if fwd_header_size_min <= 14.0:
                    dict['fwd_header_size_min'] = fwd_header_size_min
                    threshholds.append(['fwd_header_size_min', '<=', 14.0])
                    if fwd_header_size_tot <= 4.0:
                        dict['fwd_header_size_tot'] = fwd_header_size_tot
                        threshholds.append(['fwd_header_size_tot', '<=', 4.0])
                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                    else:  # if fwd_header_size_tot > 4.0
                        dict['fwd_header_size_tot'] = fwd_header_size_tot
                        threshholds.append(['fwd_header_size_tot', '>', 4.0])
                        if id_orig_p <= 2748.0:
                            dict['id_orig_p'] = id_orig_p
                            threshholds.append(['id_orig_p', '<=', 2748.0])
                            if fwd_pkts_tot <= 20.5:
                                dict['fwd_pkts_tot'] = fwd_pkts_tot
                                threshholds.append(['fwd_pkts_tot', '<=', 20.5])
                                if fwd_subflow_bytes <= 4.0:
                                    dict['fwd_subflow_bytes'] = fwd_subflow_bytes
                                    threshholds.append(['fwd_subflow_bytes', '<=', 4.0])
                                    if id_orig_p <= 66.5:
                                        dict['id_orig_p'] = id_orig_p
                                        threshholds.append(['id_orig_p', '<=', 66.5])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if id_orig_p > 66.5
                                        dict['id_orig_p'] = id_orig_p
                                        threshholds.append(['id_orig_p', '>', 66.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if fwd_subflow_bytes > 4.0
                                    dict['fwd_subflow_bytes'] = fwd_subflow_bytes
                                    threshholds.append(['fwd_subflow_bytes', '>', 4.0])
                                    if fwd_pkts_payload_max <= 49.0:
                                        dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                        threshholds.append(['fwd_pkts_payload_max', '<=', 49.0])
                                        return [[0.03571429, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.96428571, 0.   ]], dict, threshholds
                                    else:  # if fwd_pkts_payload_max > 49.0
                                        dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                        threshholds.append(['fwd_pkts_payload_max', '>', 49.0])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.33333333, 0.   , 0.66666667, 0.   ]], dict, threshholds
                            else:  # if fwd_pkts_tot > 20.5
                                dict['fwd_pkts_tot'] = fwd_pkts_tot
                                threshholds.append(['fwd_pkts_tot', '>', 20.5])
                                return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if id_orig_p > 2748.0
                            dict['id_orig_p'] = id_orig_p
                            threshholds.append(['id_orig_p', '>', 2748.0])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                else:  # if fwd_header_size_min > 14.0
                    dict['fwd_header_size_min'] = fwd_header_size_min
                    threshholds.append(['fwd_header_size_min', '>', 14.0])
                    if id_orig_p <= 49867.5:
                        dict['id_orig_p'] = id_orig_p
                        threshholds.append(['id_orig_p', '<=', 49867.5])
                        if id_orig_p <= 37122.0:
                            dict['id_orig_p'] = id_orig_p
                            threshholds.append(['id_orig_p', '<=', 37122.0])
                            if flow_ACK_flag_count <= 0.5:
                                dict['flow_ACK_flag_count'] = flow_ACK_flag_count
                                threshholds.append(['flow_ACK_flag_count', '<=', 0.5])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0.]], dict, threshholds
                            else:  # if flow_ACK_flag_count > 0.5
                                dict['flow_ACK_flag_count'] = flow_ACK_flag_count
                                threshholds.append(['flow_ACK_flag_count', '>', 0.5])
                                if flow_FIN_flag_count <= 0.5:
                                    dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                                    threshholds.append(['flow_FIN_flag_count', '<=', 0.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                else:  # if flow_FIN_flag_count > 0.5
                                    dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                                    threshholds.append(['flow_FIN_flag_count', '>', 0.5])
                                    return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if id_orig_p > 37122.0
                            dict['id_orig_p'] = id_orig_p
                            threshholds.append(['id_orig_p', '>', 37122.0])
                            if fwd_header_size_max <= 30.0:
                                dict['fwd_header_size_max'] = fwd_header_size_max
                                threshholds.append(['fwd_header_size_max', '<=', 30.0])
                                return [[0., 0., 0., 0., 0., 1., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_header_size_max > 30.0
                                dict['fwd_header_size_max'] = fwd_header_size_max
                                threshholds.append(['fwd_header_size_max', '>', 30.0])
                                return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if id_orig_p > 49867.5
                        dict['id_orig_p'] = id_orig_p
                        threshholds.append(['id_orig_p', '>', 49867.5])
                        if flow_ACK_flag_count <= 0.5:
                            dict['flow_ACK_flag_count'] = flow_ACK_flag_count
                            threshholds.append(['flow_ACK_flag_count', '<=', 0.5])
                            if fwd_header_size_max <= 36.0:
                                dict['fwd_header_size_max'] = fwd_header_size_max
                                threshholds.append(['fwd_header_size_max', '<=', 36.0])
                                if flow_FIN_flag_count <= 0.5:
                                    dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                                    threshholds.append(['flow_FIN_flag_count', '<=', 0.5])
                                    if fwd_header_size_tot <= 28.0:
                                        dict['fwd_header_size_tot'] = fwd_header_size_tot
                                        threshholds.append(['fwd_header_size_tot', '<=', 28.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                    else:  # if fwd_header_size_tot > 28.0
                                        dict['fwd_header_size_tot'] = fwd_header_size_tot
                                        threshholds.append(['fwd_header_size_tot', '>', 28.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if flow_FIN_flag_count > 0.5
                                    dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                                    threshholds.append(['flow_FIN_flag_count', '>', 0.5])
                                    if id_resp_p <= 51.0:
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '<=', 51.0])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.   , 0.86666667,  0.   , 0.   , 0.   , 0.13333333, 0.   , 0.   ]], dict, threshholds
                                    else:  # if id_resp_p > 51.0
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '>', 51.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0.]], dict, threshholds
                            else:  # if fwd_header_size_max > 36.0
                                dict['fwd_header_size_max'] = fwd_header_size_max
                                threshholds.append(['fwd_header_size_max', '>', 36.0])
                                if id_resp_p <= 261.5:
                                    dict['id_resp_p'] = id_resp_p
                                    threshholds.append(['id_resp_p', '<=', 261.5])
                                    if id_orig_p <= 58386.0:
                                        dict['id_orig_p'] = id_orig_p
                                        threshholds.append(['id_orig_p', '<=', 58386.0])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if id_orig_p > 58386.0
                                        dict['id_orig_p'] = id_orig_p
                                        threshholds.append(['id_orig_p', '>', 58386.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                else:  # if id_resp_p > 261.5
                                    dict['id_resp_p'] = id_resp_p
                                    threshholds.append(['id_resp_p', '>', 261.5])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if flow_ACK_flag_count > 0.5
                            dict['flow_ACK_flag_count'] = flow_ACK_flag_count
                            threshholds.append(['flow_ACK_flag_count', '>', 0.5])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
            else:  # if active_avg > 0.48
                dict['active_avg'] = active_avg
                threshholds.append(['active_avg', '>', 0.48])
                if fwd_URG_flag_count <= 0.5:
                    dict['fwd_URG_flag_count'] = fwd_URG_flag_count
                    threshholds.append(['fwd_URG_flag_count', '<=', 0.5])
                    if active_tot <= 5.48:
                        dict['active_tot'] = active_tot
                        threshholds.append(['active_tot', '<=', 5.48])
                        if active_min <= 4.41:
                            dict['active_min'] = active_min
                            threshholds.append(['active_min', '<=', 4.41])
                            if fwd_header_size_min <= 30.0:
                                dict['fwd_header_size_min'] = fwd_header_size_min
                                threshholds.append(['fwd_header_size_min', '<=', 30.0])
                                if fwd_pkts_tot <= 1.5:
                                    dict['fwd_pkts_tot'] = fwd_pkts_tot
                                    threshholds.append(['fwd_pkts_tot', '<=', 1.5])
                                    return [[0., 0., 0., 0., 0., 0., 1., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_pkts_tot > 1.5
                                    dict['fwd_pkts_tot'] = fwd_pkts_tot
                                    threshholds.append(['fwd_pkts_tot', '>', 1.5])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_header_size_min > 30.0
                                dict['fwd_header_size_min'] = fwd_header_size_min
                                threshholds.append(['fwd_header_size_min', '>', 30.0])
                                return [[0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if active_min > 4.41
                            dict['active_min'] = active_min
                            threshholds.append(['active_min', '>', 4.41])
                            if fwd_init_window_size <= 32632.0:
                                dict['fwd_init_window_size'] = fwd_init_window_size
                                threshholds.append(['fwd_init_window_size', '<=', 32632.0])
                                return [[0., 0., 0., 0., 0., 0., 1., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_init_window_size > 32632.0
                                dict['fwd_init_window_size'] = fwd_init_window_size
                                threshholds.append(['fwd_init_window_size', '>', 32632.0])
                                return [[0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if active_tot > 5.48
                        dict['active_tot'] = active_tot
                        threshholds.append(['active_tot', '>', 5.48])
                        if bwd_header_size_min <= 22.0:
                            dict['bwd_header_size_min'] = bwd_header_size_min
                            threshholds.append(['bwd_header_size_min', '<=', 22.0])
                            if fwd_iat_tot <= 2.98:
                                dict['fwd_iat_tot'] = fwd_iat_tot
                                threshholds.append(['fwd_iat_tot', '<=', 2.98])
                                if fwd_header_size_min <= 30.0:
                                    dict['fwd_header_size_min'] = fwd_header_size_min
                                    threshholds.append(['fwd_header_size_min', '<=', 30.0])
                                    if flow_pkts_payload_max <= 45.5:
                                        dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                                        threshholds.append(['flow_pkts_payload_max', '<=', 45.5])
                                        return [[0.00141243, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.99858757, 0.   , 0.   , 0.   , 0.   , 0.   ]], dict, threshholds
                                    else:  # if flow_pkts_payload_max > 45.5
                                        dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                                        threshholds.append(['flow_pkts_payload_max', '>', 45.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                else:  # if fwd_header_size_min > 30.0
                                    dict['fwd_header_size_min'] = fwd_header_size_min
                                    threshholds.append(['fwd_header_size_min', '>', 30.0])
                                    if flow_iat_min <= 14454.48:
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '<=', 14454.48])
                                        return [[0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if flow_iat_min > 14454.48
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '>', 14454.48])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_iat_tot > 2.98
                                dict['fwd_iat_tot'] = fwd_iat_tot
                                threshholds.append(['fwd_iat_tot', '>', 2.98])
                                if fwd_header_size_max <= 36.0:
                                    dict['fwd_header_size_max'] = fwd_header_size_max
                                    threshholds.append(['fwd_header_size_max', '<=', 36.0])
                                    if id_resp_p <= 288.5:
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '<=', 288.5])
                                        return [[0.0625, 0.    , 0.    , 0.    , 0.    , 0.    , 0.    , 0.    , 0.    ,  0.    , 0.8125, 0.125 ]], dict, threshholds
                                    else:  # if id_resp_p > 288.5
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '>', 288.5])
                                        return [[0.08333333, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.16666667, 0.   , 0.   , 0.16666667, 0.58333333]], dict, threshholds
                                else:  # if fwd_header_size_max > 36.0
                                    dict['fwd_header_size_max'] = fwd_header_size_max
                                    threshholds.append(['fwd_header_size_max', '>', 36.0])
                                    if fwd_pkts_per_sec <= 0.98:
                                        dict['fwd_pkts_per_sec'] = fwd_pkts_per_sec
                                        threshholds.append(['fwd_pkts_per_sec', '<=', 0.98])
                                        return [[0.2, 0.6, 0. , 0.2, 0. , 0. , 0. , 0. , 0. , 0. , 0. , 0. ]], dict, threshholds
                                    else:  # if fwd_pkts_per_sec > 0.98
                                        dict['fwd_pkts_per_sec'] = fwd_pkts_per_sec
                                        threshholds.append(['fwd_pkts_per_sec', '>', 0.98])
                                        return [[0.9  , 0.06666667, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.   , 0.03333333]], dict, threshholds
                        else:  # if bwd_header_size_min > 22.0
                            dict['bwd_header_size_min'] = bwd_header_size_min
                            threshholds.append(['bwd_header_size_min', '>', 22.0])
                            if active_avg <= 2753144.5:
                                dict['active_avg'] = active_avg
                                threshholds.append(['active_avg', '<=', 2753144.5])
                                if flow_CWR_flag_count <= 1.0:
                                    dict['flow_CWR_flag_count'] = flow_CWR_flag_count
                                    threshholds.append(['flow_CWR_flag_count', '<=', 1.0])
                                    if id_resp_p <= 1163.0:
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '<=', 1163.0])
                                        return [[0.95698925, 0.   , 0.   , 0.01075269, 0.   , 0.   ,  0.   , 0.01075269, 0.   , 0.   , 0.02150538, 0.   ]], dict, threshholds
                                    else:  # if id_resp_p > 1163.0
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '>', 1163.0])
                                        return [[0.  , 0.  , 0.  , 0.5 , 0.  , 0.  , 0.  , 0.25, 0.  , 0.  , 0.  , 0.25]], dict, threshholds
                                else:  # if flow_CWR_flag_count > 1.0
                                    dict['flow_CWR_flag_count'] = flow_CWR_flag_count
                                    threshholds.append(['flow_CWR_flag_count', '>', 1.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                            else:  # if active_avg > 2753144.5
                                dict['active_avg'] = active_avg
                                threshholds.append(['active_avg', '>', 2753144.5])
                                if bwd_iat_avg <= 2003424.12:
                                    dict['bwd_iat_avg'] = bwd_iat_avg
                                    threshholds.append(['bwd_iat_avg', '<=', 2003424.12])
                                    if bwd_pkts_per_sec <= 0.96:
                                        dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                                        threshholds.append(['bwd_pkts_per_sec', '<=', 0.96])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                    else:  # if bwd_pkts_per_sec > 0.96
                                        dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                                        threshholds.append(['bwd_pkts_per_sec', '>', 0.96])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if bwd_iat_avg > 2003424.12
                                    dict['bwd_iat_avg'] = bwd_iat_avg
                                    threshholds.append(['bwd_iat_avg', '>', 2003424.12])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                else:  # if fwd_URG_flag_count > 0.5
                    dict['fwd_URG_flag_count'] = fwd_URG_flag_count
                    threshholds.append(['fwd_URG_flag_count', '>', 0.5])
                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0.]], dict, threshholds
        else:  # if flow_pkts_payload_max > 114.5
            dict['flow_pkts_payload_max'] = flow_pkts_payload_max
            threshholds.append(['flow_pkts_payload_max', '>', 114.5])
            if fwd_pkts_payload_tot <= 128.5:
                dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                threshholds.append(['fwd_pkts_payload_tot', '<=', 128.5])
                if flow_SYN_flag_count <= 0.5:
                    dict['flow_SYN_flag_count'] = flow_SYN_flag_count
                    threshholds.append(['flow_SYN_flag_count', '<=', 0.5])
                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                else:  # if flow_SYN_flag_count > 0.5
                    dict['flow_SYN_flag_count'] = flow_SYN_flag_count
                    threshholds.append(['flow_SYN_flag_count', '>', 0.5])
                    return [[0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
            else:  # if fwd_pkts_payload_tot > 128.5
                dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                threshholds.append(['fwd_pkts_payload_tot', '>', 128.5])
                if fwd_pkts_payload_max <= 1303.5:
                    dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                    threshholds.append(['fwd_pkts_payload_max', '<=', 1303.5])
                    if idle_tot <= 65861864.0:
                        dict['idle_tot'] = idle_tot
                        threshholds.append(['idle_tot', '<=', 65861864.0])
                        if id_resp_p <= 255.0:
                            dict['id_resp_p'] = id_resp_p
                            threshholds.append(['id_resp_p', '<=', 255.0])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                        else:  # if id_resp_p > 255.0
                            dict['id_resp_p'] = id_resp_p
                            threshholds.append(['id_resp_p', '>', 255.0])
                            if id_orig_p <= 50143.5:
                                dict['id_orig_p'] = id_orig_p
                                threshholds.append(['id_orig_p', '<=', 50143.5])
                                if fwd_iat_avg <= 1684483.62:
                                    dict['fwd_iat_avg'] = fwd_iat_avg
                                    threshholds.append(['fwd_iat_avg', '<=', 1684483.62])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_iat_avg > 1684483.62
                                    dict['fwd_iat_avg'] = fwd_iat_avg
                                    threshholds.append(['fwd_iat_avg', '>', 1684483.62])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                            else:  # if id_orig_p > 50143.5
                                dict['id_orig_p'] = id_orig_p
                                threshholds.append(['id_orig_p', '>', 50143.5])
                                if flow_iat_avg <= 4123927.75:
                                    dict['flow_iat_avg'] = flow_iat_avg
                                    threshholds.append(['flow_iat_avg', '<=', 4123927.75])
                                    if flow_pkts_payload_min <= 189.0:
                                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                                        threshholds.append(['flow_pkts_payload_min', '<=', 189.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                    else:  # if flow_pkts_payload_min > 189.0
                                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                                        threshholds.append(['flow_pkts_payload_min', '>', 189.0])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.14285714, 0.   , 0.85714286, 0.   ]], dict, threshholds
                                else:  # if flow_iat_avg > 4123927.75
                                    dict['flow_iat_avg'] = flow_iat_avg
                                    threshholds.append(['flow_iat_avg', '>', 4123927.75])
                                    if fwd_iat_avg <= 5616297.25:
                                        dict['fwd_iat_avg'] = fwd_iat_avg
                                        threshholds.append(['fwd_iat_avg', '<=', 5616297.25])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                    else:  # if fwd_iat_avg > 5616297.25
                                        dict['fwd_iat_avg'] = fwd_iat_avg
                                        threshholds.append(['fwd_iat_avg', '>', 5616297.25])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                    else:  # if idle_tot > 65861864.0
                        dict['idle_tot'] = idle_tot
                        threshholds.append(['idle_tot', '>', 65861864.0])
                        if fwd_pkts_payload_std <= 81.49:
                            dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                            threshholds.append(['fwd_pkts_payload_std', '<=', 81.49])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                        else:  # if fwd_pkts_payload_std > 81.49
                            dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                            threshholds.append(['fwd_pkts_payload_std', '>', 81.49])
                            return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                else:  # if fwd_pkts_payload_max > 1303.5
                    dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                    threshholds.append(['fwd_pkts_payload_max', '>', 1303.5])
                    if bwd_header_size_max <= 20.0:
                        dict['bwd_header_size_max'] = bwd_header_size_max
                        threshholds.append(['bwd_header_size_max', '<=', 20.0])
                        if bwd_iat_min <= 37.07:
                            dict['bwd_iat_min'] = bwd_iat_min
                            threshholds.append(['bwd_iat_min', '<=', 37.07])
                            return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if bwd_iat_min > 37.07
                            dict['bwd_iat_min'] = bwd_iat_min
                            threshholds.append(['bwd_iat_min', '>', 37.07])
                            if fwd_iat_max <= 71053.51:
                                dict['fwd_iat_max'] = fwd_iat_max
                                threshholds.append(['fwd_iat_max', '<=', 71053.51])
                                if active_min <= 224767.45:
                                    dict['active_min'] = active_min
                                    threshholds.append(['active_min', '<=', 224767.45])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if active_min > 224767.45
                                    dict['active_min'] = active_min
                                    threshholds.append(['active_min', '>', 224767.45])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                            else:  # if fwd_iat_max > 71053.51
                                dict['fwd_iat_max'] = fwd_iat_max
                                threshholds.append(['fwd_iat_max', '>', 71053.51])
                                return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if bwd_header_size_max > 20.0
                        dict['bwd_header_size_max'] = bwd_header_size_max
                        threshholds.append(['bwd_header_size_max', '>', 20.0])
                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
    else:  # if service > 0.5
        dict['service'] = service
        threshholds.append(['service', '>', 0.5])
        if idle_min <= 11728255.0:
            dict['idle_min'] = idle_min
            threshholds.append(['idle_min', '<=', 11728255.0])
            if fwd_pkts_payload_min <= 36.5:
                dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                threshholds.append(['fwd_pkts_payload_min', '<=', 36.5])
                if fwd_iat_min <= 39.46:
                    dict['fwd_iat_min'] = fwd_iat_min
                    threshholds.append(['fwd_iat_min', '<=', 39.46])
                    if flow_pkts_payload_max <= 488.5:
                        dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                        threshholds.append(['flow_pkts_payload_max', '<=', 488.5])
                        if fwd_pkts_payload_tot <= 175.0:
                            dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                            threshholds.append(['fwd_pkts_payload_tot', '<=', 175.0])
                            if bwd_pkts_per_sec <= 1.42:
                                dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                                threshholds.append(['bwd_pkts_per_sec', '<=', 1.42])
                                if flow_pkts_payload_tot <= 24.5:
                                    dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                    threshholds.append(['flow_pkts_payload_tot', '<=', 24.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                else:  # if flow_pkts_payload_tot > 24.5
                                    dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                    threshholds.append(['flow_pkts_payload_tot', '>', 24.5])
                                    if flow_pkts_payload_avg <= 171.28:
                                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                        threshholds.append(['flow_pkts_payload_avg', '<=', 171.28])
                                        return [[0.99, 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.01, 0.  ]], dict, threshholds
                                    else:  # if flow_pkts_payload_avg > 171.28
                                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                        threshholds.append(['flow_pkts_payload_avg', '>', 171.28])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                            else:  # if bwd_pkts_per_sec > 1.42
                                dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                                threshholds.append(['bwd_pkts_per_sec', '>', 1.42])
                                if fwd_pkts_payload_avg <= 31.5:
                                    dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                    threshholds.append(['fwd_pkts_payload_avg', '<=', 31.5])
                                    if flow_pkts_payload_tot <= 141.0:
                                        dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                        threshholds.append(['flow_pkts_payload_tot', '<=', 141.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                    else:  # if flow_pkts_payload_tot > 141.0
                                        dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                        threshholds.append(['flow_pkts_payload_tot', '>', 141.0])
                                        return [[0.015625, 0. , 0. , 0. , 0. , 0. , 0. ,  0. , 0. , 0. , 0.109375, 0.875   ]], dict, threshholds
                                else:  # if fwd_pkts_payload_avg > 31.5
                                    dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                    threshholds.append(['fwd_pkts_payload_avg', '>', 31.5])
                                    if bwd_pkts_payload_std <= 22.63:
                                        dict['bwd_pkts_payload_std'] = bwd_pkts_payload_std
                                        threshholds.append(['bwd_pkts_payload_std', '<=', 22.63])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.98113208, 0.01886792]], dict, threshholds
                                    else:  # if bwd_pkts_payload_std > 22.63
                                        dict['bwd_pkts_payload_std'] = bwd_pkts_payload_std
                                        threshholds.append(['bwd_pkts_payload_std', '>', 22.63])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if fwd_pkts_payload_tot > 175.0
                            dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                            threshholds.append(['fwd_pkts_payload_tot', '>', 175.0])
                            if active_tot <= 540.02:
                                dict['active_tot'] = active_tot
                                threshholds.append(['active_tot', '<=', 540.02])
                                if flow_pkts_per_sec <= 15683.31:
                                    dict['flow_pkts_per_sec'] = flow_pkts_per_sec
                                    threshholds.append(['flow_pkts_per_sec', '<=', 15683.31])
                                    if flow_iat_tot <= 522.02:
                                        dict['flow_iat_tot'] = flow_iat_tot
                                        threshholds.append(['flow_iat_tot', '<=', 522.02])
                                        return [[0.   , 0.48888889, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.51111111, 0.   , 0.   , 0.   ]], dict, threshholds
                                    else:  # if flow_iat_tot > 522.02
                                        dict['flow_iat_tot'] = flow_iat_tot
                                        threshholds.append(['flow_iat_tot', '>', 522.02])
                                        return [[0.   , 0.63829787, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.36170213, 0.   , 0.   , 0.   ]], dict, threshholds
                                else:  # if flow_pkts_per_sec > 15683.31
                                    dict['flow_pkts_per_sec'] = flow_pkts_per_sec
                                    threshholds.append(['flow_pkts_per_sec', '>', 15683.31])
                                    if active_min <= 175.48:
                                        dict['active_min'] = active_min
                                        threshholds.append(['active_min', '<=', 175.48])
                                        return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if active_min > 175.48
                                        dict['active_min'] = active_min
                                        threshholds.append(['active_min', '>', 175.48])
                                        return [[0.   , 0.19469027, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.80530973, 0.   , 0.   , 0.   ]], dict, threshholds
                            else:  # if active_tot > 540.02
                                dict['active_tot'] = active_tot
                                threshholds.append(['active_tot', '>', 540.02])
                                if id_resp_p <= 66.5:
                                    dict['id_resp_p'] = id_resp_p
                                    threshholds.append(['id_resp_p', '<=', 66.5])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if id_resp_p > 66.5
                                    dict['id_resp_p'] = id_resp_p
                                    threshholds.append(['id_resp_p', '>', 66.5])
                                    if active_tot <= 11864633.0:
                                        dict['active_tot'] = active_tot
                                        threshholds.append(['active_tot', '<=', 11864633.0])
                                        return [[0.   , 0.98993289, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.01006711, 0.   , 0.   , 0.   ]], dict, threshholds
                                    else:  # if active_tot > 11864633.0
                                        dict['active_tot'] = active_tot
                                        threshholds.append(['active_tot', '>', 11864633.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                    else:  # if flow_pkts_payload_max > 488.5
                        dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                        threshholds.append(['flow_pkts_payload_max', '>', 488.5])
                        if down_up_ratio <= 4.03:
                            dict['down_up_ratio'] = down_up_ratio
                            threshholds.append(['down_up_ratio', '<=', 4.03])
                            if id_resp_p <= 37.5:
                                dict['id_resp_p'] = id_resp_p
                                threshholds.append(['id_resp_p', '<=', 37.5])
                                return [[0., 0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if id_resp_p > 37.5
                                dict['id_resp_p'] = id_resp_p
                                threshholds.append(['id_resp_p', '>', 37.5])
                                if fwd_header_size_max <= 42.0:
                                    dict['fwd_header_size_max'] = fwd_header_size_max
                                    threshholds.append(['fwd_header_size_max', '<=', 42.0])
                                    if flow_iat_avg <= 528.34:
                                        dict['flow_iat_avg'] = flow_iat_avg
                                        threshholds.append(['flow_iat_avg', '<=', 528.34])
                                        return [[0.94117647, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.05882353, 0.   , 0.   , 0.   ]], dict, threshholds
                                    else:  # if flow_iat_avg > 528.34
                                        dict['flow_iat_avg'] = flow_iat_avg
                                        threshholds.append(['flow_iat_avg', '>', 528.34])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_header_size_max > 42.0
                                    dict['fwd_header_size_max'] = fwd_header_size_max
                                    threshholds.append(['fwd_header_size_max', '>', 42.0])
                                    if flow_iat_max <= 61700578.0:
                                        dict['flow_iat_max'] = flow_iat_max
                                        threshholds.append(['flow_iat_max', '<=', 61700578.0])
                                        return [[0.97674419, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.02325581, 0.   ]], dict, threshholds
                                    else:  # if flow_iat_max > 61700578.0
                                        dict['flow_iat_max'] = flow_iat_max
                                        threshholds.append(['flow_iat_max', '>', 61700578.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if down_up_ratio > 4.03
                            dict['down_up_ratio'] = down_up_ratio
                            threshholds.append(['down_up_ratio', '>', 4.03])
                            return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                else:  # if fwd_iat_min > 39.46
                    dict['fwd_iat_min'] = fwd_iat_min
                    threshholds.append(['fwd_iat_min', '>', 39.46])
                    if fwd_last_window_size <= 501.5:
                        dict['fwd_last_window_size'] = fwd_last_window_size
                        threshholds.append(['fwd_last_window_size', '<=', 501.5])
                        if idle_std <= 3412.31:
                            dict['idle_std'] = idle_std
                            threshholds.append(['idle_std', '<=', 3412.31])
                            if flow_iat_std <= 263215.73:
                                dict['flow_iat_std'] = flow_iat_std
                                threshholds.append(['flow_iat_std', '<=', 263215.73])
                                if bwd_subflow_pkts <= 0.5:
                                    dict['bwd_subflow_pkts'] = bwd_subflow_pkts
                                    threshholds.append(['bwd_subflow_pkts', '<=', 0.5])
                                    if active_max <= 142488.48:
                                        dict['active_max'] = active_max
                                        threshholds.append(['active_max', '<=', 142488.48])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                    else:  # if active_max > 142488.48
                                        dict['active_max'] = active_max
                                        threshholds.append(['active_max', '>', 142488.48])
                                        return [[0.66666667, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.33333333, 0.   ]], dict, threshholds
                                else:  # if bwd_subflow_pkts > 0.5
                                    dict['bwd_subflow_pkts'] = bwd_subflow_pkts
                                    threshholds.append(['bwd_subflow_pkts', '>', 0.5])
                                    if flow_iat_min <= 17.4:
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '<=', 17.4])
                                        return [[0.91304348, 0.   , 0.   , 0.   , 0.04347826, 0.   ,  0.   , 0.   , 0.04347826, 0.   , 0.   , 0.   ]], dict, threshholds
                                    else:  # if flow_iat_min > 17.4
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '>', 17.4])
                                        return [[5.62667042e-04, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  0.00000000e+00, 1.40666760e-04, 0.00000000e+00, 0.00000000e+00,  1.40666760e-04, 0.00000000e+00, 9.99155999e-01, 0.00000000e+00]], dict, threshholds
                            else:  # if flow_iat_std > 263215.73
                                dict['flow_iat_std'] = flow_iat_std
                                threshholds.append(['flow_iat_std', '>', 263215.73])
                                if flow_pkts_per_sec <= 9.31:
                                    dict['flow_pkts_per_sec'] = flow_pkts_per_sec
                                    threshholds.append(['flow_pkts_per_sec', '<=', 9.31])
                                    if flow_FIN_flag_count <= 0.5:
                                        dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                                        threshholds.append(['flow_FIN_flag_count', '<=', 0.5])
                                        return [[0.19047619, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.76190476, 0.04761905]], dict, threshholds
                                    else:  # if flow_FIN_flag_count > 0.5
                                        dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                                        threshholds.append(['flow_FIN_flag_count', '>', 0.5])
                                        return [[0.83333333, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.01282051, 0.14102564, 0.01282051]], dict, threshholds
                                else:  # if flow_pkts_per_sec > 9.31
                                    dict['flow_pkts_per_sec'] = flow_pkts_per_sec
                                    threshholds.append(['flow_pkts_per_sec', '>', 9.31])
                                    if fwd_pkts_payload_max <= 676.0:
                                        dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                        threshholds.append(['fwd_pkts_payload_max', '<=', 676.0])
                                        return [[0. , 0. , 0. , 0.2, 0. , 0. , 0. , 0. , 0. , 0. , 0.8, 0. ]], dict, threshholds
                                    else:  # if fwd_pkts_payload_max > 676.0
                                        dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                        threshholds.append(['fwd_pkts_payload_max', '>', 676.0])
                                        return [[0.04545455, 0.   , 0.   , 0.   , 0.95454545, 0.   ,  0.   , 0.   , 0.   , 0.   , 0.   , 0.   ]], dict, threshholds
                        else:  # if idle_std > 3412.31
                            dict['idle_std'] = idle_std
                            threshholds.append(['idle_std', '>', 3412.31])
                            if fwd_pkts_tot <= 10.5:
                                dict['fwd_pkts_tot'] = fwd_pkts_tot
                                threshholds.append(['fwd_pkts_tot', '<=', 10.5])
                                if bwd_data_pkts_tot <= 2.5:
                                    dict['bwd_data_pkts_tot'] = bwd_data_pkts_tot
                                    threshholds.append(['bwd_data_pkts_tot', '<=', 2.5])
                                    if fwd_subflow_pkts <= 2.33:
                                        dict['fwd_subflow_pkts'] = fwd_subflow_pkts
                                        threshholds.append(['fwd_subflow_pkts', '<=', 2.33])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                    else:  # if fwd_subflow_pkts > 2.33
                                        dict['fwd_subflow_pkts'] = fwd_subflow_pkts
                                        threshholds.append(['fwd_subflow_pkts', '>', 2.33])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if bwd_data_pkts_tot > 2.5
                                    dict['bwd_data_pkts_tot'] = bwd_data_pkts_tot
                                    threshholds.append(['bwd_data_pkts_tot', '>', 2.5])
                                    return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_pkts_tot > 10.5
                                dict['fwd_pkts_tot'] = fwd_pkts_tot
                                threshholds.append(['fwd_pkts_tot', '>', 10.5])
                                if fwd_pkts_payload_std <= 230.79:
                                    dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                                    threshholds.append(['fwd_pkts_payload_std', '<=', 230.79])
                                    if fwd_header_size_max <= 36.0:
                                        dict['fwd_header_size_max'] = fwd_header_size_max
                                        threshholds.append(['fwd_header_size_max', '<=', 36.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                    else:  # if fwd_header_size_max > 36.0
                                        dict['fwd_header_size_max'] = fwd_header_size_max
                                        threshholds.append(['fwd_header_size_max', '>', 36.0])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_pkts_payload_std > 230.79
                                    dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                                    threshholds.append(['fwd_pkts_payload_std', '>', 230.79])
                                    if bwd_data_pkts_tot <= 6.5:
                                        dict['bwd_data_pkts_tot'] = bwd_data_pkts_tot
                                        threshholds.append(['bwd_data_pkts_tot', '<=', 6.5])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if bwd_data_pkts_tot > 6.5
                                        dict['bwd_data_pkts_tot'] = bwd_data_pkts_tot
                                        threshholds.append(['bwd_data_pkts_tot', '>', 6.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                    else:  # if fwd_last_window_size > 501.5
                        dict['fwd_last_window_size'] = fwd_last_window_size
                        threshholds.append(['fwd_last_window_size', '>', 501.5])
                        if flow_pkts_payload_std <= 15.19:
                            dict['flow_pkts_payload_std'] = flow_pkts_payload_std
                            threshholds.append(['flow_pkts_payload_std', '<=', 15.19])
                            return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if flow_pkts_payload_std > 15.19
                            dict['flow_pkts_payload_std'] = flow_pkts_payload_std
                            threshholds.append(['flow_pkts_payload_std', '>', 15.19])
                            if active_max <= 300522.09:
                                dict['active_max'] = active_max
                                threshholds.append(['active_max', '<=', 300522.09])
                                if fwd_data_pkts_tot <= 1.5:
                                    dict['fwd_data_pkts_tot'] = fwd_data_pkts_tot
                                    threshholds.append(['fwd_data_pkts_tot', '<=', 1.5])
                                    if fwd_header_size_tot <= 234.0:
                                        dict['fwd_header_size_tot'] = fwd_header_size_tot
                                        threshholds.append(['fwd_header_size_tot', '<=', 234.0])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if fwd_header_size_tot > 234.0
                                        dict['fwd_header_size_tot'] = fwd_header_size_tot
                                        threshholds.append(['fwd_header_size_tot', '>', 234.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if fwd_data_pkts_tot > 1.5
                                    dict['fwd_data_pkts_tot'] = fwd_data_pkts_tot
                                    threshholds.append(['fwd_data_pkts_tot', '>', 1.5])
                                    if service <= 2.5:
                                        dict['service'] = service
                                        threshholds.append(['service', '<=', 2.5])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if service > 2.5
                                        dict['service'] = service
                                        threshholds.append(['service', '>', 2.5])
                                        return [[0.   , 0.98076923, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.01923077, 0.   ]], dict, threshholds
                            else:  # if active_max > 300522.09
                                dict['active_max'] = active_max
                                threshholds.append(['active_max', '>', 300522.09])
                                if fwd_bulk_rate <= 1042.58:
                                    dict['fwd_bulk_rate'] = fwd_bulk_rate
                                    threshholds.append(['fwd_bulk_rate', '<=', 1042.58])
                                    if bwd_subflow_bytes <= 3039.0:
                                        dict['bwd_subflow_bytes'] = bwd_subflow_bytes
                                        threshholds.append(['bwd_subflow_bytes', '<=', 3039.0])
                                        return [[0.02702703, 0.02027027, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.01351351, 0.93918919]], dict, threshholds
                                    else:  # if bwd_subflow_bytes > 3039.0
                                        dict['bwd_subflow_bytes'] = bwd_subflow_bytes
                                        threshholds.append(['bwd_subflow_bytes', '>', 3039.0])
                                        return [[0.375, 0.   , 0.   , 0.   , 0.   , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.625, 0.   ]], dict, threshholds
                                else:  # if fwd_bulk_rate > 1042.58
                                    dict['fwd_bulk_rate'] = fwd_bulk_rate
                                    threshholds.append(['fwd_bulk_rate', '>', 1042.58])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
            else:  # if fwd_pkts_payload_min > 36.5
                dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                threshholds.append(['fwd_pkts_payload_min', '>', 36.5])
                if service <= 4.0:
                    dict['service'] = service
                    threshholds.append(['service', '<=', 4.0])
                    if flow_duration <= 0.0:
                        dict['flow_duration'] = flow_duration
                        threshholds.append(['flow_duration', '<=', 0.0])
                        if service <= 1.5:
                            dict['service'] = service
                            threshholds.append(['service', '<=', 1.5])
                            if flow_pkts_payload_tot <= 291.0:
                                dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                threshholds.append(['flow_pkts_payload_tot', '<=', 291.0])
                                if flow_pkts_payload_max <= 263.0:
                                    dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                                    threshholds.append(['flow_pkts_payload_max', '<=', 263.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                else:  # if flow_pkts_payload_max > 263.0
                                    dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                                    threshholds.append(['flow_pkts_payload_max', '>', 263.0])
                                    return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if flow_pkts_payload_tot > 291.0
                                dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                threshholds.append(['flow_pkts_payload_tot', '>', 291.0])
                                if fwd_pkts_payload_avg <= 307.0:
                                    dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                    threshholds.append(['fwd_pkts_payload_avg', '<=', 307.0])
                                    return [[0.25, 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.75, 0.  ]], dict, threshholds
                                else:  # if fwd_pkts_payload_avg > 307.0
                                    dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                    threshholds.append(['fwd_pkts_payload_avg', '>', 307.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if service > 1.5
                            dict['service'] = service
                            threshholds.append(['service', '>', 1.5])
                            if id_orig_p <= 19061.0:
                                dict['id_orig_p'] = id_orig_p
                                threshholds.append(['id_orig_p', '<=', 19061.0])
                                if fwd_pkts_payload_min <= 105.0:
                                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                                    threshholds.append(['fwd_pkts_payload_min', '<=', 105.0])
                                    if flow_pkts_payload_min <= 53.5:
                                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                                        threshholds.append(['flow_pkts_payload_min', '<=', 53.5])
                                        return [[0.12 , 0.01333333, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.86666667, 0.   ]], dict, threshholds
                                    else:  # if flow_pkts_payload_min > 53.5
                                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                                        threshholds.append(['flow_pkts_payload_min', '>', 53.5])
                                        return [[0. , 0. , 0. , 0. , 0. , 0. , 0. , 0. , 0.4, 0. , 0.6, 0. ]], dict, threshholds
                                else:  # if fwd_pkts_payload_min > 105.0
                                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                                    threshholds.append(['fwd_pkts_payload_min', '>', 105.0])
                                    if flow_pkts_payload_avg <= 112.5:
                                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                        threshholds.append(['flow_pkts_payload_avg', '<=', 112.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                    else:  # if flow_pkts_payload_avg > 112.5
                                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                        threshholds.append(['flow_pkts_payload_avg', '>', 112.5])
                                        return [[0.76744186, 0.   , 0.   , 0.   , 0.04651163, 0.   ,  0.   , 0.   , 0.02325581, 0.   , 0.1627907 , 0.   ]], dict, threshholds
                            else:  # if id_orig_p > 19061.0
                                dict['id_orig_p'] = id_orig_p
                                threshholds.append(['id_orig_p', '>', 19061.0])
                                if flow_iat_max <= 1037.12:
                                    dict['flow_iat_max'] = flow_iat_max
                                    threshholds.append(['flow_iat_max', '<=', 1037.12])
                                    if flow_pkts_payload_avg <= 50.5:
                                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                        threshholds.append(['flow_pkts_payload_avg', '<=', 50.5])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if flow_pkts_payload_avg > 50.5
                                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                        threshholds.append(['flow_pkts_payload_avg', '>', 50.5])
                                        return [[9.89433237e-01, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  9.60614793e-04, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  0.00000000e+00, 0.00000000e+00, 9.60614793e-03, 0.00000000e+00]], dict, threshholds
                                else:  # if flow_iat_max > 1037.12
                                    dict['flow_iat_max'] = flow_iat_max
                                    threshholds.append(['flow_iat_max', '>', 1037.12])
                                    if fwd_iat_min <= 2.98:
                                        dict['fwd_iat_min'] = fwd_iat_min
                                        threshholds.append(['fwd_iat_min', '<=', 2.98])
                                        return [[0.55555556, 0.   , 0.   , 0.   , 0.11111111, 0.11111111,  0.   , 0.   , 0.11111111, 0.   , 0.11111111, 0.   ]], dict, threshholds
                                    else:  # if fwd_iat_min > 2.98
                                        dict['fwd_iat_min'] = fwd_iat_min
                                        threshholds.append(['fwd_iat_min', '>', 2.98])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if flow_duration > 0.0
                        dict['flow_duration'] = flow_duration
                        threshholds.append(['flow_duration', '>', 0.0])
                        if bwd_iat_max <= 12.99:
                            dict['bwd_iat_max'] = bwd_iat_max
                            threshholds.append(['bwd_iat_max', '<=', 12.99])
                            if flow_duration <= 0.07:
                                dict['flow_duration'] = flow_duration
                                threshholds.append(['flow_duration', '<=', 0.07])
                                if active_min <= 8119.94:
                                    dict['active_min'] = active_min
                                    threshholds.append(['active_min', '<=', 8119.94])
                                    if fwd_pkts_payload_tot <= 48.5:
                                        dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                                        threshholds.append(['fwd_pkts_payload_tot', '<=', 48.5])
                                        return [[0.43333333, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.56666667, 0.   ]], dict, threshholds
                                    else:  # if fwd_pkts_payload_tot > 48.5
                                        dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                                        threshholds.append(['fwd_pkts_payload_tot', '>', 48.5])
                                        return [[0.74074074, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.03703704, 0.03703704, 0.18518519, 0.   ]], dict, threshholds
                                else:  # if active_min > 8119.94
                                    dict['active_min'] = active_min
                                    threshholds.append(['active_min', '>', 8119.94])
                                    if fwd_pkts_payload_avg <= 42.5:
                                        dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                        threshholds.append(['fwd_pkts_payload_avg', '<=', 42.5])
                                        return [[0.18, 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.82, 0.  ]], dict, threshholds
                                    else:  # if fwd_pkts_payload_avg > 42.5
                                        dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                        threshholds.append(['fwd_pkts_payload_avg', '>', 42.5])
                                        return [[0.34782609, 0.   , 0.   , 0.   , 0.00869565, 0.00869565,  0.   , 0.   , 0.04347826, 0.00869565, 0.5826087 , 0.   ]], dict, threshholds
                            else:  # if flow_duration > 0.07
                                dict['flow_duration'] = flow_duration
                                threshholds.append(['flow_duration', '>', 0.07])
                                if fwd_pkts_payload_min <= 127.0:
                                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                                    threshholds.append(['fwd_pkts_payload_min', '<=', 127.0])
                                    if flow_pkts_payload_min <= 38.5:
                                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                                        threshholds.append(['flow_pkts_payload_min', '<=', 38.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                    else:  # if flow_pkts_payload_min > 38.5
                                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                                        threshholds.append(['flow_pkts_payload_min', '>', 38.5])
                                        return [[0.63736264, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.36263736, 0.   ]], dict, threshholds
                                else:  # if fwd_pkts_payload_min > 127.0
                                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                                    threshholds.append(['fwd_pkts_payload_min', '>', 127.0])
                                    if flow_pkts_payload_std <= 1.41:
                                        dict['flow_pkts_payload_std'] = flow_pkts_payload_std
                                        threshholds.append(['flow_pkts_payload_std', '<=', 1.41])
                                        return [[0.   , 0.22222222, 0.   , 0.   , 0.22222222, 0.   ,  0.   , 0.   , 0.55555556, 0.   , 0.   , 0.   ]], dict, threshholds
                                    else:  # if flow_pkts_payload_std > 1.41
                                        dict['flow_pkts_payload_std'] = flow_pkts_payload_std
                                        threshholds.append(['flow_pkts_payload_std', '>', 1.41])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if bwd_iat_max > 12.99
                            dict['bwd_iat_max'] = bwd_iat_max
                            threshholds.append(['bwd_iat_max', '>', 12.99])
                            if bwd_pkts_payload_std <= 7.42:
                                dict['bwd_pkts_payload_std'] = bwd_pkts_payload_std
                                threshholds.append(['bwd_pkts_payload_std', '<=', 7.42])
                                if bwd_iat_std <= 10.42:
                                    dict['bwd_iat_std'] = bwd_iat_std
                                    threshholds.append(['bwd_iat_std', '<=', 10.42])
                                    if flow_iat_min <= 153.9:
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '<=', 153.9])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if flow_iat_min > 153.9
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '>', 153.9])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if bwd_iat_std > 10.42
                                    dict['bwd_iat_std'] = bwd_iat_std
                                    threshholds.append(['bwd_iat_std', '>', 10.42])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if bwd_pkts_payload_std > 7.42
                                dict['bwd_pkts_payload_std'] = bwd_pkts_payload_std
                                threshholds.append(['bwd_pkts_payload_std', '>', 7.42])
                                if fwd_pkts_payload_max <= 57.5:
                                    dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                    threshholds.append(['fwd_pkts_payload_max', '<=', 57.5])
                                    if bwd_iat_min <= 489102.97:
                                        dict['bwd_iat_min'] = bwd_iat_min
                                        threshholds.append(['bwd_iat_min', '<=', 489102.97])
                                        return [[9.97247706e-01, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  9.17431193e-04, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  1.83486239e-03, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00]], dict, threshholds
                                    else:  # if bwd_iat_min > 489102.97
                                        dict['bwd_iat_min'] = bwd_iat_min
                                        threshholds.append(['bwd_iat_min', '>', 489102.97])
                                        return [[0.83333333, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.16666667, 0.   ]], dict, threshholds
                                else:  # if fwd_pkts_payload_max > 57.5
                                    dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                    threshholds.append(['fwd_pkts_payload_max', '>', 57.5])
                                    if fwd_iat_avg <= 28.97:
                                        dict['fwd_iat_avg'] = fwd_iat_avg
                                        threshholds.append(['fwd_iat_avg', '<=', 28.97])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if fwd_iat_avg > 28.97
                                        dict['fwd_iat_avg'] = fwd_iat_avg
                                        threshholds.append(['fwd_iat_avg', '>', 28.97])
                                        return [[0.83333333, 0.   , 0.   , 0.   , 0.   , 0.02777778,  0.   , 0.   , 0.08333333, 0.02777778, 0.02777778, 0.   ]], dict, threshholds
                else:  # if service > 4.0
                    dict['service'] = service
                    threshholds.append(['service', '>', 4.0])
                    if bwd_pkts_per_sec <= 7.39:
                        dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                        threshholds.append(['bwd_pkts_per_sec', '<=', 7.39])
                        if active_tot <= 242258.43:
                            dict['active_tot'] = active_tot
                            threshholds.append(['active_tot', '<=', 242258.43])
                            if active_avg <= 92067.95:
                                dict['active_avg'] = active_avg
                                threshholds.append(['active_avg', '<=', 92067.95])
                                if id_orig_p <= 49268.5:
                                    dict['id_orig_p'] = id_orig_p
                                    threshholds.append(['id_orig_p', '<=', 49268.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if id_orig_p > 49268.5
                                    dict['id_orig_p'] = id_orig_p
                                    threshholds.append(['id_orig_p', '>', 49268.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                            else:  # if active_avg > 92067.95
                                dict['active_avg'] = active_avg
                                threshholds.append(['active_avg', '>', 92067.95])
                                if active_min <= 224077.59:
                                    dict['active_min'] = active_min
                                    threshholds.append(['active_min', '<=', 224077.59])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if active_min > 224077.59
                                    dict['active_min'] = active_min
                                    threshholds.append(['active_min', '>', 224077.59])
                                    if fwd_pkts_per_sec <= 4.31:
                                        dict['fwd_pkts_per_sec'] = fwd_pkts_per_sec
                                        threshholds.append(['fwd_pkts_per_sec', '<=', 4.31])
                                        return [[0.5, 0. , 0. , 0. , 0. , 0. , 0. , 0. , 0.5, 0. , 0. , 0. ]], dict, threshholds
                                    else:  # if fwd_pkts_per_sec > 4.31
                                        dict['fwd_pkts_per_sec'] = fwd_pkts_per_sec
                                        threshholds.append(['fwd_pkts_per_sec', '>', 4.31])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if active_tot > 242258.43
                            dict['active_tot'] = active_tot
                            threshholds.append(['active_tot', '>', 242258.43])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                    else:  # if bwd_pkts_per_sec > 7.39
                        dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                        threshholds.append(['bwd_pkts_per_sec', '>', 7.39])
                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
        else:  # if idle_min > 11728255.0
            dict['idle_min'] = idle_min
            threshholds.append(['idle_min', '>', 11728255.0])
            if id_resp_p <= 1163.0:
                dict['id_resp_p'] = id_resp_p
                threshholds.append(['id_resp_p', '<=', 1163.0])
                if flow_FIN_flag_count <= 1.5:
                    dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                    threshholds.append(['flow_FIN_flag_count', '<=', 1.5])
                    if flow_iat_min <= 20.03:
                        dict['flow_iat_min'] = flow_iat_min
                        threshholds.append(['flow_iat_min', '<=', 20.03])
                        if fwd_header_size_tot <= 300.0:
                            dict['fwd_header_size_tot'] = fwd_header_size_tot
                            threshholds.append(['fwd_header_size_tot', '<=', 300.0])
                            return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if fwd_header_size_tot > 300.0
                            dict['fwd_header_size_tot'] = fwd_header_size_tot
                            threshholds.append(['fwd_header_size_tot', '>', 300.0])
                            if fwd_bulk_bytes <= 224.5:
                                dict['fwd_bulk_bytes'] = fwd_bulk_bytes
                                threshholds.append(['fwd_bulk_bytes', '<=', 224.5])
                                return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_bulk_bytes > 224.5
                                dict['fwd_bulk_bytes'] = fwd_bulk_bytes
                                threshholds.append(['fwd_bulk_bytes', '>', 224.5])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                    else:  # if flow_iat_min > 20.03
                        dict['flow_iat_min'] = flow_iat_min
                        threshholds.append(['flow_iat_min', '>', 20.03])
                        if fwd_iat_avg <= 40222.15:
                            dict['fwd_iat_avg'] = fwd_iat_avg
                            threshholds.append(['fwd_iat_avg', '<=', 40222.15])
                            if flow_duration <= 41.87:
                                dict['flow_duration'] = flow_duration
                                threshholds.append(['flow_duration', '<=', 41.87])
                                return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if flow_duration > 41.87
                                dict['flow_duration'] = flow_duration
                                threshholds.append(['flow_duration', '>', 41.87])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if fwd_iat_avg > 40222.15
                            dict['fwd_iat_avg'] = fwd_iat_avg
                            threshholds.append(['fwd_iat_avg', '>', 40222.15])
                            if flow_iat_min <= 30.52:
                                dict['flow_iat_min'] = flow_iat_min
                                threshholds.append(['flow_iat_min', '<=', 30.52])
                                if fwd_data_pkts_tot <= 7.5:
                                    dict['fwd_data_pkts_tot'] = fwd_data_pkts_tot
                                    threshholds.append(['fwd_data_pkts_tot', '<=', 7.5])
                                    return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_data_pkts_tot > 7.5
                                    dict['fwd_data_pkts_tot'] = fwd_data_pkts_tot
                                    threshholds.append(['fwd_data_pkts_tot', '>', 7.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                            else:  # if flow_iat_min > 30.52
                                dict['flow_iat_min'] = flow_iat_min
                                threshholds.append(['flow_iat_min', '>', 30.52])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                else:  # if flow_FIN_flag_count > 1.5
                    dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                    threshholds.append(['flow_FIN_flag_count', '>', 1.5])
                    if fwd_iat_max <= 62440524.0:
                        dict['fwd_iat_max'] = fwd_iat_max
                        threshholds.append(['fwd_iat_max', '<=', 62440524.0])
                        if fwd_init_window_size <= 64887.5:
                            dict['fwd_init_window_size'] = fwd_init_window_size
                            threshholds.append(['fwd_init_window_size', '<=', 64887.5])
                            if flow_ACK_flag_count <= 15.5:
                                dict['flow_ACK_flag_count'] = flow_ACK_flag_count
                                threshholds.append(['flow_ACK_flag_count', '<=', 15.5])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                            else:  # if flow_ACK_flag_count > 15.5
                                dict['flow_ACK_flag_count'] = flow_ACK_flag_count
                                threshholds.append(['flow_ACK_flag_count', '>', 15.5])
                                if service <= 6.0:
                                    dict['service'] = service
                                    threshholds.append(['service', '<=', 6.0])
                                    return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if service > 6.0
                                    dict['service'] = service
                                    threshholds.append(['service', '>', 6.0])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if fwd_init_window_size > 64887.5
                            dict['fwd_init_window_size'] = fwd_init_window_size
                            threshholds.append(['fwd_init_window_size', '>', 64887.5])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                    else:  # if fwd_iat_max > 62440524.0
                        dict['fwd_iat_max'] = fwd_iat_max
                        threshholds.append(['fwd_iat_max', '>', 62440524.0])
                        if flow_iat_avg <= 38091879.0:
                            dict['flow_iat_avg'] = flow_iat_avg
                            threshholds.append(['flow_iat_avg', '<=', 38091879.0])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if flow_iat_avg > 38091879.0
                            dict['flow_iat_avg'] = flow_iat_avg
                            threshholds.append(['flow_iat_avg', '>', 38091879.0])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
            else:  # if id_resp_p > 1163.0
                dict['id_resp_p'] = id_resp_p
                threshholds.append(['id_resp_p', '>', 1163.0])
                if fwd_pkts_payload_tot <= 844.0:
                    dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                    threshholds.append(['fwd_pkts_payload_tot', '<=', 844.0])
                    return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                else:  # if fwd_pkts_payload_tot > 844.0
                    dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                    threshholds.append(['fwd_pkts_payload_tot', '>', 844.0])
                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
