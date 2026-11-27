#Target Lables:(MQTT_Publish, Thing_Speak, Wipro_bulb, ARP_poisioning, DDOS_Slowloris, DOS_SYN_Hping, Metasploit_Brute_Force_SSH, NMAP_FIN_SCAN, NMAP_OS_DETECTION, NMAP_TCP_scan, NMAP_UDP_SCAN, NMAP_XMAS_TREE_SCAN):
def predict(id_orig_p, id_resp_p, proto, service, flow_duration, fwd_pkts_tot, bwd_pkts_tot, fwd_data_pkts_tot, bwd_data_pkts_tot, fwd_pkts_per_sec, bwd_pkts_per_sec, flow_pkts_per_sec, down_up_ratio, fwd_header_size_tot, fwd_header_size_min, fwd_header_size_max, bwd_header_size_tot, bwd_header_size_min, bwd_header_size_max, flow_FIN_flag_count, flow_SYN_flag_count, flow_RST_flag_count, fwd_PSH_flag_count, bwd_PSH_flag_count, flow_ACK_flag_count, fwd_URG_flag_count, bwd_URG_flag_count, flow_CWR_flag_count, flow_ECE_flag_count, fwd_pkts_payload_min, fwd_pkts_payload_max, fwd_pkts_payload_tot, fwd_pkts_payload_avg, fwd_pkts_payload_std, bwd_pkts_payload_min, bwd_pkts_payload_max, bwd_pkts_payload_tot, bwd_pkts_payload_avg, bwd_pkts_payload_std, flow_pkts_payload_min, flow_pkts_payload_max, flow_pkts_payload_tot, flow_pkts_payload_avg, flow_pkts_payload_std, fwd_iat_min, fwd_iat_max, fwd_iat_tot, fwd_iat_avg, fwd_iat_std, bwd_iat_min, bwd_iat_max, bwd_iat_tot, bwd_iat_avg, bwd_iat_std, flow_iat_min, flow_iat_max, flow_iat_tot, flow_iat_avg, flow_iat_std, payload_bytes_per_second, fwd_subflow_pkts, bwd_subflow_pkts, fwd_subflow_bytes, bwd_subflow_bytes, fwd_bulk_bytes, bwd_bulk_bytes, fwd_bulk_packets, bwd_bulk_packets, fwd_bulk_rate, bwd_bulk_rate, active_min, active_max, active_tot, active_avg, active_std, idle_min, idle_max, idle_tot, idle_avg, idle_std, fwd_init_window_size, bwd_init_window_size, fwd_last_window_size):
    dict = {}
    threshholds = []
    if fwd_pkts_payload_min <= 119.5:
        dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
        threshholds.append(['fwd_pkts_payload_min', '<=', 119.5])
        if fwd_pkts_payload_avg <= 11.05:
            dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
            threshholds.append(['fwd_pkts_payload_avg', '<=', 11.05])
            if service <= 4.5:
                dict['service'] = service
                threshholds.append(['service', '<=', 4.5])
                if fwd_header_size_tot <= 12.0:
                    dict['fwd_header_size_tot'] = fwd_header_size_tot
                    threshholds.append(['fwd_header_size_tot', '<=', 12.0])
                    if flow_pkts_payload_avg <= 7.5:
                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                        threshholds.append(['flow_pkts_payload_avg', '<=', 7.5])
                        if id_orig_p <= 25105.5:
                            dict['id_orig_p'] = id_orig_p
                            threshholds.append(['id_orig_p', '<=', 25105.5])
                            if bwd_pkts_tot <= 0.5:
                                dict['bwd_pkts_tot'] = bwd_pkts_tot
                                threshholds.append(['bwd_pkts_tot', '<=', 0.5])
                                if id_orig_p <= 66.5:
                                    dict['id_orig_p'] = id_orig_p
                                    threshholds.append(['id_orig_p', '<=', 66.5])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if id_orig_p > 66.5
                                    dict['id_orig_p'] = id_orig_p
                                    threshholds.append(['id_orig_p', '>', 66.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                            else:  # if bwd_pkts_tot > 0.5
                                dict['bwd_pkts_tot'] = bwd_pkts_tot
                                threshholds.append(['bwd_pkts_tot', '>', 0.5])
                                return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if id_orig_p > 25105.5
                            dict['id_orig_p'] = id_orig_p
                            threshholds.append(['id_orig_p', '>', 25105.5])
                            if fwd_header_size_tot <= 4.0:
                                dict['fwd_header_size_tot'] = fwd_header_size_tot
                                threshholds.append(['fwd_header_size_tot', '<=', 4.0])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                            else:  # if fwd_header_size_tot > 4.0
                                dict['fwd_header_size_tot'] = fwd_header_size_tot
                                threshholds.append(['fwd_header_size_tot', '>', 4.0])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                    else:  # if flow_pkts_payload_avg > 7.5
                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                        threshholds.append(['flow_pkts_payload_avg', '>', 7.5])
                        if flow_pkts_payload_tot <= 456.0:
                            dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                            threshholds.append(['flow_pkts_payload_tot', '<=', 456.0])
                            if flow_iat_avg <= 77.01:
                                dict['flow_iat_avg'] = flow_iat_avg
                                threshholds.append(['flow_iat_avg', '<=', 77.01])
                                if fwd_pkts_payload_min <= 9.5:
                                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                                    threshholds.append(['fwd_pkts_payload_min', '<=', 9.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if fwd_pkts_payload_min > 9.5
                                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                                    threshholds.append(['fwd_pkts_payload_min', '>', 9.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                            else:  # if flow_iat_avg > 77.01
                                dict['flow_iat_avg'] = flow_iat_avg
                                threshholds.append(['flow_iat_avg', '>', 77.01])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                        else:  # if flow_pkts_payload_tot > 456.0
                            dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                            threshholds.append(['flow_pkts_payload_tot', '>', 456.0])
                            if bwd_iat_tot <= 6343.96:
                                dict['bwd_iat_tot'] = bwd_iat_tot
                                threshholds.append(['bwd_iat_tot', '<=', 6343.96])
                                return [[0.94117647, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.05882353, 0.   , 0.   , 0.   ]], dict, threshholds
                            else:  # if bwd_iat_tot > 6343.96
                                dict['bwd_iat_tot'] = bwd_iat_tot
                                threshholds.append(['bwd_iat_tot', '>', 6343.96])
                                if flow_iat_tot <= 121068.47:
                                    dict['flow_iat_tot'] = flow_iat_tot
                                    threshholds.append(['flow_iat_tot', '<=', 121068.47])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                else:  # if flow_iat_tot > 121068.47
                                    dict['flow_iat_tot'] = flow_iat_tot
                                    threshholds.append(['flow_iat_tot', '>', 121068.47])
                                    if flow_iat_min <= 41867898.0:
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '<=', 41867898.0])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if flow_iat_min > 41867898.0
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '>', 41867898.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                else:  # if fwd_header_size_tot > 12.0
                    dict['fwd_header_size_tot'] = fwd_header_size_tot
                    threshholds.append(['fwd_header_size_tot', '>', 12.0])
                    if fwd_last_window_size <= 44405.0:
                        dict['fwd_last_window_size'] = fwd_last_window_size
                        threshholds.append(['fwd_last_window_size', '<=', 44405.0])
                        if flow_FIN_flag_count <= 0.5:
                            dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                            threshholds.append(['flow_FIN_flag_count', '<=', 0.5])
                            if bwd_pkts_per_sec <= 10878.47:
                                dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                                threshholds.append(['bwd_pkts_per_sec', '<=', 10878.47])
                                if bwd_header_size_min <= 34.0:
                                    dict['bwd_header_size_min'] = bwd_header_size_min
                                    threshholds.append(['bwd_header_size_min', '<=', 34.0])
                                    if flow_pkts_payload_tot <= 4.0:
                                        dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                        threshholds.append(['flow_pkts_payload_tot', '<=', 4.0])
                                        return [[0.125, 0.   , 0.   , 0.   , 0.   , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.125, 0.75 ]], dict, threshholds
                                    else:  # if flow_pkts_payload_tot > 4.0
                                        dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                        threshholds.append(['flow_pkts_payload_tot', '>', 4.0])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.33333333, 0.   , 0.   , 0.66666667, 0.   ]], dict, threshholds
                                else:  # if bwd_header_size_min > 34.0
                                    dict['bwd_header_size_min'] = bwd_header_size_min
                                    threshholds.append(['bwd_header_size_min', '>', 34.0])
                                    if fwd_pkts_per_sec <= 484.28:
                                        dict['fwd_pkts_per_sec'] = fwd_pkts_per_sec
                                        threshholds.append(['fwd_pkts_per_sec', '<=', 484.28])
                                        return [[0.95238095, 0.   , 0.   , 0.02380952, 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.02380952, 0.   ]], dict, threshholds
                                    else:  # if fwd_pkts_per_sec > 484.28
                                        dict['fwd_pkts_per_sec'] = fwd_pkts_per_sec
                                        threshholds.append(['fwd_pkts_per_sec', '>', 484.28])
                                        return [[0.4, 0. , 0. , 0.2, 0. , 0. , 0. , 0.4, 0. , 0. , 0. , 0. ]], dict, threshholds
                            else:  # if bwd_pkts_per_sec > 10878.47
                                dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                                threshholds.append(['bwd_pkts_per_sec', '>', 10878.47])
                                return [[0., 0., 0., 0., 0., 0., 1., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if flow_FIN_flag_count > 0.5
                            dict['flow_FIN_flag_count'] = flow_FIN_flag_count
                            threshholds.append(['flow_FIN_flag_count', '>', 0.5])
                            if fwd_header_size_tot <= 26.0:
                                dict['fwd_header_size_tot'] = fwd_header_size_tot
                                threshholds.append(['fwd_header_size_tot', '<=', 26.0])
                                if down_up_ratio <= 0.5:
                                    dict['down_up_ratio'] = down_up_ratio
                                    threshholds.append(['down_up_ratio', '<=', 0.5])
                                    if id_resp_p <= 51.0:
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '<=', 51.0])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.   , 0.85185185,  0.   , 0.   , 0.   , 0.14814815, 0.   , 0.   ]], dict, threshholds
                                    else:  # if id_resp_p > 51.0
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '>', 51.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0.]], dict, threshholds
                                else:  # if down_up_ratio > 0.5
                                    dict['down_up_ratio'] = down_up_ratio
                                    threshholds.append(['down_up_ratio', '>', 0.5])
                                    if flow_iat_min <= 915.41:
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '<=', 915.41])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0.]], dict, threshholds
                                    else:  # if flow_iat_min > 915.41
                                        dict['flow_iat_min'] = flow_iat_min
                                        threshholds.append(['flow_iat_min', '>', 915.41])
                                        return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_header_size_tot > 26.0
                                dict['fwd_header_size_tot'] = fwd_header_size_tot
                                threshholds.append(['fwd_header_size_tot', '>', 26.0])
                                if fwd_iat_tot <= 6610.04:
                                    dict['fwd_iat_tot'] = fwd_iat_tot
                                    threshholds.append(['fwd_iat_tot', '<=', 6610.04])
                                    return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_iat_tot > 6610.04
                                    dict['fwd_iat_tot'] = fwd_iat_tot
                                    threshholds.append(['fwd_iat_tot', '>', 6610.04])
                                    if payload_bytes_per_second <= 3435.88:
                                        dict['payload_bytes_per_second'] = payload_bytes_per_second
                                        threshholds.append(['payload_bytes_per_second', '<=', 3435.88])
                                        return [[0.98648649, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.01351351, 0.   ]], dict, threshholds
                                    else:  # if payload_bytes_per_second > 3435.88
                                        dict['payload_bytes_per_second'] = payload_bytes_per_second
                                        threshholds.append(['payload_bytes_per_second', '>', 3435.88])
                                        return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if fwd_last_window_size > 44405.0
                        dict['fwd_last_window_size'] = fwd_last_window_size
                        threshholds.append(['fwd_last_window_size', '>', 44405.0])
                        if bwd_pkts_per_sec <= 12500.37:
                            dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                            threshholds.append(['bwd_pkts_per_sec', '<=', 12500.37])
                            if bwd_header_size_max <= 22.0:
                                dict['bwd_header_size_max'] = bwd_header_size_max
                                threshholds.append(['bwd_header_size_max', '<=', 22.0])
                                if active_min <= 3069897.88:
                                    dict['active_min'] = active_min
                                    threshholds.append(['active_min', '<=', 3069897.88])
                                    if fwd_init_window_size <= 64887.5:
                                        dict['fwd_init_window_size'] = fwd_init_window_size
                                        threshholds.append(['fwd_init_window_size', '<=', 64887.5])
                                        return [[0.95762712, 0.01694915, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.01694915, 0.   , 0.00847458, 0.   ]], dict, threshholds
                                    else:  # if fwd_init_window_size > 64887.5
                                        dict['fwd_init_window_size'] = fwd_init_window_size
                                        threshholds.append(['fwd_init_window_size', '>', 64887.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                else:  # if active_min > 3069897.88
                                    dict['active_min'] = active_min
                                    threshholds.append(['active_min', '>', 3069897.88])
                                    if fwd_iat_std <= 735859.44:
                                        dict['fwd_iat_std'] = fwd_iat_std
                                        threshholds.append(['fwd_iat_std', '<=', 735859.44])
                                        return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if fwd_iat_std > 735859.44
                                        dict['fwd_iat_std'] = fwd_iat_std
                                        threshholds.append(['fwd_iat_std', '>', 735859.44])
                                        return [[0. , 0.5, 0. , 0.5, 0. , 0. , 0. , 0. , 0. , 0. , 0. , 0. ]], dict, threshholds
                            else:  # if bwd_header_size_max > 22.0
                                dict['bwd_header_size_max'] = bwd_header_size_max
                                threshholds.append(['bwd_header_size_max', '>', 22.0])
                                if fwd_subflow_pkts <= 1.38:
                                    dict['fwd_subflow_pkts'] = fwd_subflow_pkts
                                    threshholds.append(['fwd_subflow_pkts', '<=', 1.38])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if fwd_subflow_pkts > 1.38
                                    dict['fwd_subflow_pkts'] = fwd_subflow_pkts
                                    threshholds.append(['fwd_subflow_pkts', '>', 1.38])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                        else:  # if bwd_pkts_per_sec > 12500.37
                            dict['bwd_pkts_per_sec'] = bwd_pkts_per_sec
                            threshholds.append(['bwd_pkts_per_sec', '>', 12500.37])
                            return [[0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0., 0.]], dict, threshholds
            else:  # if service > 4.5
                dict['service'] = service
                threshholds.append(['service', '>', 4.5])
                if bwd_bulk_rate <= 83662.14:
                    dict['bwd_bulk_rate'] = bwd_bulk_rate
                    threshholds.append(['bwd_bulk_rate', '<=', 83662.14])
                    return [[0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                else:  # if bwd_bulk_rate > 83662.14
                    dict['bwd_bulk_rate'] = bwd_bulk_rate
                    threshholds.append(['bwd_bulk_rate', '>', 83662.14])
                    if active_avg <= 3183209.44:
                        dict['active_avg'] = active_avg
                        threshholds.append(['active_avg', '<=', 3183209.44])
                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if active_avg > 3183209.44
                        dict['active_avg'] = active_avg
                        threshholds.append(['active_avg', '>', 3183209.44])
                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
        else:  # if fwd_pkts_payload_avg > 11.05
            dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
            threshholds.append(['fwd_pkts_payload_avg', '>', 11.05])
            if active_tot <= 15791.65:
                dict['active_tot'] = active_tot
                threshholds.append(['active_tot', '<=', 15791.65])
                if fwd_pkts_payload_min <= 40.5:
                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                    threshholds.append(['fwd_pkts_payload_min', '<=', 40.5])
                    if fwd_pkts_payload_std <= 57.89:
                        dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                        threshholds.append(['fwd_pkts_payload_std', '<=', 57.89])
                        if flow_pkts_payload_min <= 39.5:
                            dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                            threshholds.append(['flow_pkts_payload_min', '<=', 39.5])
                            if fwd_subflow_pkts <= 6.0:
                                dict['fwd_subflow_pkts'] = fwd_subflow_pkts
                                threshholds.append(['fwd_subflow_pkts', '<=', 6.0])
                                if flow_pkts_payload_std <= 65.76:
                                    dict['flow_pkts_payload_std'] = flow_pkts_payload_std
                                    threshholds.append(['flow_pkts_payload_std', '<=', 65.76])
                                    if fwd_pkts_payload_avg <= 28.5:
                                        dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                        threshholds.append(['fwd_pkts_payload_avg', '<=', 28.5])
                                        return [[0.11111111, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.63888889, 0.   , 0.25 , 0.   ]], dict, threshholds
                                    else:  # if fwd_pkts_payload_avg > 28.5
                                        dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                        threshholds.append(['fwd_pkts_payload_avg', '>', 28.5])
                                        return [[0.9453303 , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.01822323, 0.   , 0.03189066, 0.00455581]], dict, threshholds
                                else:  # if flow_pkts_payload_std > 65.76
                                    dict['flow_pkts_payload_std'] = flow_pkts_payload_std
                                    threshholds.append(['flow_pkts_payload_std', '>', 65.76])
                                    if flow_pkts_payload_min <= 31.5:
                                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                                        threshholds.append(['flow_pkts_payload_min', '<=', 31.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                    else:  # if flow_pkts_payload_min > 31.5
                                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                                        threshholds.append(['flow_pkts_payload_min', '>', 31.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                            else:  # if fwd_subflow_pkts > 6.0
                                dict['fwd_subflow_pkts'] = fwd_subflow_pkts
                                threshholds.append(['fwd_subflow_pkts', '>', 6.0])
                                if payload_bytes_per_second <= 415607.62:
                                    dict['payload_bytes_per_second'] = payload_bytes_per_second
                                    threshholds.append(['payload_bytes_per_second', '<=', 415607.62])
                                    if flow_iat_max <= 321.51:
                                        dict['flow_iat_max'] = flow_iat_max
                                        threshholds.append(['flow_iat_max', '<=', 321.51])
                                        return [[0. , 0.5, 0. , 0. , 0. , 0. , 0. , 0. , 0.5, 0. , 0. , 0. ]], dict, threshholds
                                    else:  # if flow_iat_max > 321.51
                                        dict['flow_iat_max'] = flow_iat_max
                                        threshholds.append(['flow_iat_max', '>', 321.51])
                                        return [[0.   , 0.67213115, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.32786885, 0.   , 0.   , 0.   ]], dict, threshholds
                                else:  # if payload_bytes_per_second > 415607.62
                                    dict['payload_bytes_per_second'] = payload_bytes_per_second
                                    threshholds.append(['payload_bytes_per_second', '>', 415607.62])
                                    if id_orig_p <= 51501.0:
                                        dict['id_orig_p'] = id_orig_p
                                        threshholds.append(['id_orig_p', '<=', 51501.0])
                                        return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if id_orig_p > 51501.0
                                        dict['id_orig_p'] = id_orig_p
                                        threshholds.append(['id_orig_p', '>', 51501.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                        else:  # if flow_pkts_payload_min > 39.5
                            dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                            threshholds.append(['flow_pkts_payload_min', '>', 39.5])
                            if active_max <= 80.47:
                                dict['active_max'] = active_max
                                threshholds.append(['active_max', '<=', 80.47])
                                if id_resp_p <= 19060.5:
                                    dict['id_resp_p'] = id_resp_p
                                    threshholds.append(['id_resp_p', '<=', 19060.5])
                                    if id_orig_p <= 62498.0:
                                        dict['id_orig_p'] = id_orig_p
                                        threshholds.append(['id_orig_p', '<=', 62498.0])
                                        return [[0.98445596, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.01554404, 0.   , 0.   , 0.   ]], dict, threshholds
                                    else:  # if id_orig_p > 62498.0
                                        dict['id_orig_p'] = id_orig_p
                                        threshholds.append(['id_orig_p', '>', 62498.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                else:  # if id_resp_p > 19060.5
                                    dict['id_resp_p'] = id_resp_p
                                    threshholds.append(['id_resp_p', '>', 19060.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                            else:  # if active_max > 80.47
                                dict['active_max'] = active_max
                                threshholds.append(['active_max', '>', 80.47])
                                if fwd_data_pkts_tot <= 1.5:
                                    dict['fwd_data_pkts_tot'] = fwd_data_pkts_tot
                                    threshholds.append(['fwd_data_pkts_tot', '<=', 1.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if fwd_data_pkts_tot > 1.5
                                    dict['fwd_data_pkts_tot'] = fwd_data_pkts_tot
                                    threshholds.append(['fwd_data_pkts_tot', '>', 1.5])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if fwd_pkts_payload_std > 57.89
                        dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                        threshholds.append(['fwd_pkts_payload_std', '>', 57.89])
                        if fwd_last_window_size <= 501.5:
                            dict['fwd_last_window_size'] = fwd_last_window_size
                            threshholds.append(['fwd_last_window_size', '<=', 501.5])
                            return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if fwd_last_window_size > 501.5
                            dict['fwd_last_window_size'] = fwd_last_window_size
                            threshholds.append(['fwd_last_window_size', '>', 501.5])
                            return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                else:  # if fwd_pkts_payload_min > 40.5
                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                    threshholds.append(['fwd_pkts_payload_min', '>', 40.5])
                    if fwd_pkts_payload_avg <= 65.5:
                        dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                        threshholds.append(['fwd_pkts_payload_avg', '<=', 65.5])
                        if service <= 1.0:
                            dict['service'] = service
                            threshholds.append(['service', '<=', 1.0])
                            if fwd_pkts_payload_max <= 49.0:
                                dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                threshholds.append(['fwd_pkts_payload_max', '<=', 49.0])
                                if proto <= 1.0:
                                    dict['proto'] = proto
                                    threshholds.append(['proto', '<=', 1.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if proto > 1.0
                                    dict['proto'] = proto
                                    threshholds.append(['proto', '>', 1.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_pkts_payload_max > 49.0
                                dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                threshholds.append(['fwd_pkts_payload_max', '>', 49.0])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                        else:  # if service > 1.0
                            dict['service'] = service
                            threshholds.append(['service', '>', 1.0])
                            if id_orig_p <= 8849.0:
                                dict['id_orig_p'] = id_orig_p
                                threshholds.append(['id_orig_p', '<=', 8849.0])
                                if fwd_pkts_payload_max <= 53.5:
                                    dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                    threshholds.append(['fwd_pkts_payload_max', '<=', 53.5])
                                    return [[0.12 , 0.01333333, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.86666667, 0.   ]], dict, threshholds
                                else:  # if fwd_pkts_payload_max > 53.5
                                    dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                    threshholds.append(['fwd_pkts_payload_max', '>', 53.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                            else:  # if id_orig_p > 8849.0
                                dict['id_orig_p'] = id_orig_p
                                threshholds.append(['id_orig_p', '>', 8849.0])
                                if flow_iat_tot <= 1051.55:
                                    dict['flow_iat_tot'] = flow_iat_tot
                                    threshholds.append(['flow_iat_tot', '<=', 1051.55])
                                    if fwd_pkts_payload_max <= 57.5:
                                        dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                        threshholds.append(['fwd_pkts_payload_max', '<=', 57.5])
                                        return [[9.96156310e-01, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  0.00000000e+00, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  9.60922486e-04, 0.00000000e+00, 2.88276746e-03, 0.00000000e+00]], dict, threshholds
                                    else:  # if fwd_pkts_payload_max > 57.5
                                        dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                        threshholds.append(['fwd_pkts_payload_max', '>', 57.5])
                                        return [[0.96153846, 0.   , 0.   , 0.   , 0.01282051, 0.   ,  0.   , 0.   , 0.   , 0.   , 0.02564103, 0.   ]], dict, threshholds
                                else:  # if flow_iat_tot > 1051.55
                                    dict['flow_iat_tot'] = flow_iat_tot
                                    threshholds.append(['flow_iat_tot', '>', 1051.55])
                                    if bwd_pkts_tot <= 1.5:
                                        dict['bwd_pkts_tot'] = bwd_pkts_tot
                                        threshholds.append(['bwd_pkts_tot', '<=', 1.5])
                                        return [[0.63235294, 0.   , 0.   , 0.   , 0.01470588, 0.01470588,  0.   , 0.   , 0.02941176, 0.01470588, 0.29411765, 0.   ]], dict, threshholds
                                    else:  # if bwd_pkts_tot > 1.5
                                        dict['bwd_pkts_tot'] = bwd_pkts_tot
                                        threshholds.append(['bwd_pkts_tot', '>', 1.5])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if fwd_pkts_payload_avg > 65.5
                        dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                        threshholds.append(['fwd_pkts_payload_avg', '>', 65.5])
                        if fwd_pkts_payload_tot <= 112.5:
                            dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                            threshholds.append(['fwd_pkts_payload_tot', '<=', 112.5])
                            if payload_bytes_per_second <= 65299.54:
                                dict['payload_bytes_per_second'] = payload_bytes_per_second
                                threshholds.append(['payload_bytes_per_second', '<=', 65299.54])
                                if proto <= 1.0:
                                    dict['proto'] = proto
                                    threshholds.append(['proto', '<=', 1.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if proto > 1.0
                                    dict['proto'] = proto
                                    threshholds.append(['proto', '>', 1.0])
                                    if id_resp_p <= 3626.5:
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '<=', 3626.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                    else:  # if id_resp_p > 3626.5
                                        dict['id_resp_p'] = id_resp_p
                                        threshholds.append(['id_resp_p', '>', 3626.5])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.57142857, 0.   , 0.42857143, 0.   ]], dict, threshholds
                            else:  # if payload_bytes_per_second > 65299.54
                                dict['payload_bytes_per_second'] = payload_bytes_per_second
                                threshholds.append(['payload_bytes_per_second', '>', 65299.54])
                                if bwd_pkts_payload_avg <= 121.0:
                                    dict['bwd_pkts_payload_avg'] = bwd_pkts_payload_avg
                                    threshholds.append(['bwd_pkts_payload_avg', '<=', 121.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if bwd_pkts_payload_avg > 121.0
                                    dict['bwd_pkts_payload_avg'] = bwd_pkts_payload_avg
                                    threshholds.append(['bwd_pkts_payload_avg', '>', 121.0])
                                    if flow_pkts_payload_avg <= 119.5:
                                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                        threshholds.append(['flow_pkts_payload_avg', '<=', 119.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                    else:  # if flow_pkts_payload_avg > 119.5
                                        dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                        threshholds.append(['flow_pkts_payload_avg', '>', 119.5])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if fwd_pkts_payload_tot > 112.5
                            dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                            threshholds.append(['fwd_pkts_payload_tot', '>', 112.5])
                            if fwd_pkts_payload_max <= 77.0:
                                dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                threshholds.append(['fwd_pkts_payload_max', '<=', 77.0])
                                if fwd_iat_avg <= 625.71:
                                    dict['fwd_iat_avg'] = fwd_iat_avg
                                    threshholds.append(['fwd_iat_avg', '<=', 625.71])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_iat_avg > 625.71
                                    dict['fwd_iat_avg'] = fwd_iat_avg
                                    threshholds.append(['fwd_iat_avg', '>', 625.71])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                            else:  # if fwd_pkts_payload_max > 77.0
                                dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                threshholds.append(['fwd_pkts_payload_max', '>', 77.0])
                                if fwd_pkts_payload_avg <= 104.0:
                                    dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                    threshholds.append(['fwd_pkts_payload_avg', '<=', 104.0])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_pkts_payload_avg > 104.0
                                    dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                    threshholds.append(['fwd_pkts_payload_avg', '>', 104.0])
                                    if flow_pkts_payload_max <= 112.0:
                                        dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                                        threshholds.append(['flow_pkts_payload_max', '<=', 112.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                    else:  # if flow_pkts_payload_max > 112.0
                                        dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                                        threshholds.append(['flow_pkts_payload_max', '>', 112.0])
                                        return [[0.75862069, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.24137931, 0.   ]], dict, threshholds
            else:  # if active_tot > 15791.65
                dict['active_tot'] = active_tot
                threshholds.append(['active_tot', '>', 15791.65])
                if flow_iat_min <= 18.48:
                    dict['flow_iat_min'] = flow_iat_min
                    threshholds.append(['flow_iat_min', '<=', 18.48])
                    if fwd_iat_std <= 6391251.75:
                        dict['fwd_iat_std'] = fwd_iat_std
                        threshholds.append(['fwd_iat_std', '<=', 6391251.75])
                        if active_std <= 103769777.0:
                            dict['active_std'] = active_std
                            threshholds.append(['active_std', '<=', 103769777.0])
                            if id_resp_p <= 37.5:
                                dict['id_resp_p'] = id_resp_p
                                threshholds.append(['id_resp_p', '<=', 37.5])
                                return [[0., 0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if id_resp_p > 37.5
                                dict['id_resp_p'] = id_resp_p
                                threshholds.append(['id_resp_p', '>', 37.5])
                                if fwd_init_window_size <= 64887.5:
                                    dict['fwd_init_window_size'] = fwd_init_window_size
                                    threshholds.append(['fwd_init_window_size', '<=', 64887.5])
                                    if bwd_subflow_bytes <= 12.33:
                                        dict['bwd_subflow_bytes'] = bwd_subflow_bytes
                                        threshholds.append(['bwd_subflow_bytes', '<=', 12.33])
                                        return [[0.92857143, 0.07142857, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.   , 0.   ]], dict, threshholds
                                    else:  # if bwd_subflow_bytes > 12.33
                                        dict['bwd_subflow_bytes'] = bwd_subflow_bytes
                                        threshholds.append(['bwd_subflow_bytes', '>', 12.33])
                                        return [[9.97273966e-01, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  0.00000000e+00, 0.00000000e+00, 0.00000000e+00, 0.00000000e+00,  4.54338937e-04, 0.00000000e+00, 2.27169468e-03, 0.00000000e+00]], dict, threshholds
                                else:  # if fwd_init_window_size > 64887.5
                                    dict['fwd_init_window_size'] = fwd_init_window_size
                                    threshholds.append(['fwd_init_window_size', '>', 64887.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if active_std > 103769777.0
                            dict['active_std'] = active_std
                            threshholds.append(['active_std', '>', 103769777.0])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                    else:  # if fwd_iat_std > 6391251.75
                        dict['fwd_iat_std'] = fwd_iat_std
                        threshholds.append(['fwd_iat_std', '>', 6391251.75])
                        if idle_max <= 20902356.0:
                            dict['idle_max'] = idle_max
                            threshholds.append(['idle_max', '<=', 20902356.0])
                            return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if idle_max > 20902356.0
                            dict['idle_max'] = idle_max
                            threshholds.append(['idle_max', '>', 20902356.0])
                            return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                else:  # if flow_iat_min > 18.48
                    dict['flow_iat_min'] = flow_iat_min
                    threshholds.append(['flow_iat_min', '>', 18.48])
                    if flow_pkts_payload_min <= 36.5:
                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                        threshholds.append(['flow_pkts_payload_min', '<=', 36.5])
                        if fwd_pkts_payload_std <= 209.13:
                            dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                            threshholds.append(['fwd_pkts_payload_std', '<=', 209.13])
                            if fwd_iat_max <= 2657435.5:
                                dict['fwd_iat_max'] = fwd_iat_max
                                threshholds.append(['fwd_iat_max', '<=', 2657435.5])
                                if fwd_last_window_size <= 4238.0:
                                    dict['fwd_last_window_size'] = fwd_last_window_size
                                    threshholds.append(['fwd_last_window_size', '<=', 4238.0])
                                    if fwd_subflow_bytes <= 31.5:
                                        dict['fwd_subflow_bytes'] = fwd_subflow_bytes
                                        threshholds.append(['fwd_subflow_bytes', '<=', 31.5])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.39130435, 0.60869565]], dict, threshholds
                                    else:  # if fwd_subflow_bytes > 31.5
                                        dict['fwd_subflow_bytes'] = fwd_subflow_bytes
                                        threshholds.append(['fwd_subflow_bytes', '>', 31.5])
                                        return [[2.63778981e-03, 6.94155213e-04, 0.00000000e+00, 2.77662085e-04,  0.00000000e+00, 1.38831043e-04, 0.00000000e+00, 0.00000000e+00,  1.38831043e-04, 1.38831043e-04, 9.95279745e-01, 6.94155213e-04]], dict, threshholds
                                else:  # if fwd_last_window_size > 4238.0
                                    dict['fwd_last_window_size'] = fwd_last_window_size
                                    threshholds.append(['fwd_last_window_size', '>', 4238.0])
                                    if fwd_last_window_size <= 6286.0:
                                        dict['fwd_last_window_size'] = fwd_last_window_size
                                        threshholds.append(['fwd_last_window_size', '<=', 6286.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                    else:  # if fwd_last_window_size > 6286.0
                                        dict['fwd_last_window_size'] = fwd_last_window_size
                                        threshholds.append(['fwd_last_window_size', '>', 6286.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                            else:  # if fwd_iat_max > 2657435.5
                                dict['fwd_iat_max'] = fwd_iat_max
                                threshholds.append(['fwd_iat_max', '>', 2657435.5])
                                if bwd_subflow_bytes <= 529.67:
                                    dict['bwd_subflow_bytes'] = bwd_subflow_bytes
                                    threshholds.append(['bwd_subflow_bytes', '<=', 529.67])
                                    if bwd_header_size_max <= 28.0:
                                        dict['bwd_header_size_max'] = bwd_header_size_max
                                        threshholds.append(['bwd_header_size_max', '<=', 28.0])
                                        return [[0.01388889, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.06944444, 0.91666667]], dict, threshholds
                                    else:  # if bwd_header_size_max > 28.0
                                        dict['bwd_header_size_max'] = bwd_header_size_max
                                        threshholds.append(['bwd_header_size_max', '>', 28.0])
                                        return [[0.85714286, 0.03571429, 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.10714286, 0.   ]], dict, threshholds
                                else:  # if bwd_subflow_bytes > 529.67
                                    dict['bwd_subflow_bytes'] = bwd_subflow_bytes
                                    threshholds.append(['bwd_subflow_bytes', '>', 529.67])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if fwd_pkts_payload_std > 209.13
                            dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                            threshholds.append(['fwd_pkts_payload_std', '>', 209.13])
                            if bwd_pkts_payload_min <= 26.5:
                                dict['bwd_pkts_payload_min'] = bwd_pkts_payload_min
                                threshholds.append(['bwd_pkts_payload_min', '<=', 26.5])
                                if fwd_pkts_payload_tot <= 1369.0:
                                    dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                                    threshholds.append(['fwd_pkts_payload_tot', '<=', 1369.0])
                                    if flow_pkts_payload_max <= 679.0:
                                        dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                                        threshholds.append(['flow_pkts_payload_max', '<=', 679.0])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if flow_pkts_payload_max > 679.0
                                        dict['flow_pkts_payload_max'] = flow_pkts_payload_max
                                        threshholds.append(['flow_pkts_payload_max', '>', 679.0])
                                        return [[0.   , 0.   , 0.   , 0.   , 0.375, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.25 , 0.375]], dict, threshholds
                                else:  # if fwd_pkts_payload_tot > 1369.0
                                    dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                                    threshholds.append(['fwd_pkts_payload_tot', '>', 1369.0])
                                    if fwd_pkts_payload_std <= 231.93:
                                        dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                                        threshholds.append(['fwd_pkts_payload_std', '<=', 231.93])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                    else:  # if fwd_pkts_payload_std > 231.93
                                        dict['fwd_pkts_payload_std'] = fwd_pkts_payload_std
                                        threshholds.append(['fwd_pkts_payload_std', '>', 231.93])
                                        return [[0.02173913, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.97826087, 0.   ]], dict, threshholds
                            else:  # if bwd_pkts_payload_min > 26.5
                                dict['bwd_pkts_payload_min'] = bwd_pkts_payload_min
                                threshholds.append(['bwd_pkts_payload_min', '>', 26.5])
                                if bwd_pkts_payload_avg <= 1025.25:
                                    dict['bwd_pkts_payload_avg'] = bwd_pkts_payload_avg
                                    threshholds.append(['bwd_pkts_payload_avg', '<=', 1025.25])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if bwd_pkts_payload_avg > 1025.25
                                    dict['bwd_pkts_payload_avg'] = bwd_pkts_payload_avg
                                    threshholds.append(['bwd_pkts_payload_avg', '>', 1025.25])
                                    if bwd_iat_min <= 29.68:
                                        dict['bwd_iat_min'] = bwd_iat_min
                                        threshholds.append(['bwd_iat_min', '<=', 29.68])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if bwd_iat_min > 29.68
                                        dict['bwd_iat_min'] = bwd_iat_min
                                        threshholds.append(['bwd_iat_min', '>', 29.68])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                    else:  # if flow_pkts_payload_min > 36.5
                        dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                        threshholds.append(['flow_pkts_payload_min', '>', 36.5])
                        if bwd_header_size_tot <= 12.0:
                            dict['bwd_header_size_tot'] = bwd_header_size_tot
                            threshholds.append(['bwd_header_size_tot', '<=', 12.0])
                            if active_min <= 56820.87:
                                dict['active_min'] = active_min
                                threshholds.append(['active_min', '<=', 56820.87])
                                if bwd_pkts_payload_avg <= 58.5:
                                    dict['bwd_pkts_payload_avg'] = bwd_pkts_payload_avg
                                    threshholds.append(['bwd_pkts_payload_avg', '<=', 58.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if bwd_pkts_payload_avg > 58.5
                                    dict['bwd_pkts_payload_avg'] = bwd_pkts_payload_avg
                                    threshholds.append(['bwd_pkts_payload_avg', '>', 58.5])
                                    if flow_pkts_payload_tot <= 105.0:
                                        dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                        threshholds.append(['flow_pkts_payload_tot', '<=', 105.0])
                                        return [[0.83333333, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.16666667, 0.   ]], dict, threshholds
                                    else:  # if flow_pkts_payload_tot > 105.0
                                        dict['flow_pkts_payload_tot'] = flow_pkts_payload_tot
                                        threshholds.append(['flow_pkts_payload_tot', '>', 105.0])
                                        return [[0.28205128, 0.   , 0.   , 0.   , 0.00854701, 0.00854701,  0.   , 0.   , 0.04273504, 0.00854701, 0.64957265, 0.   ]], dict, threshholds
                            else:  # if active_min > 56820.87
                                dict['active_min'] = active_min
                                threshholds.append(['active_min', '>', 56820.87])
                                if fwd_iat_min <= 948050.0:
                                    dict['fwd_iat_min'] = fwd_iat_min
                                    threshholds.append(['fwd_iat_min', '<=', 948050.0])
                                    if flow_duration <= 0.24:
                                        dict['flow_duration'] = flow_duration
                                        threshholds.append(['flow_duration', '<=', 0.24])
                                        return [[0.58333333, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.00833333, 0.   , 0.40833333, 0.   ]], dict, threshholds
                                    else:  # if flow_duration > 0.24
                                        dict['flow_duration'] = flow_duration
                                        threshholds.append(['flow_duration', '>', 0.24])
                                        return [[0.10869565, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.86956522, 0.02173913]], dict, threshholds
                                else:  # if fwd_iat_min > 948050.0
                                    dict['fwd_iat_min'] = fwd_iat_min
                                    threshholds.append(['fwd_iat_min', '>', 948050.0])
                                    if flow_iat_tot <= 13103829.0:
                                        dict['flow_iat_tot'] = flow_iat_tot
                                        threshholds.append(['flow_iat_tot', '<=', 13103829.0])
                                        return [[0.7761194, 0.  , 0.  , 0.  , 0.  , 0.  ,  0.  , 0.  , 0.  , 0.  , 0.2238806, 0.  ]], dict, threshholds
                                    else:  # if flow_iat_tot > 13103829.0
                                        dict['flow_iat_tot'] = flow_iat_tot
                                        threshholds.append(['flow_iat_tot', '>', 13103829.0])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if bwd_header_size_tot > 12.0
                            dict['bwd_header_size_tot'] = bwd_header_size_tot
                            threshholds.append(['bwd_header_size_tot', '>', 12.0])
                            if fwd_iat_tot <= 778.91:
                                dict['fwd_iat_tot'] = fwd_iat_tot
                                threshholds.append(['fwd_iat_tot', '<=', 778.91])
                                if flow_pkts_per_sec <= 90.42:
                                    dict['flow_pkts_per_sec'] = flow_pkts_per_sec
                                    threshholds.append(['flow_pkts_per_sec', '<=', 90.42])
                                    if fwd_pkts_payload_avg <= 39.5:
                                        dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                        threshholds.append(['fwd_pkts_payload_avg', '<=', 39.5])
                                        return [[0.82352941, 0.   , 0.   , 0.   , 0.   , 0.   ,  0.   , 0.   , 0.   , 0.   , 0.17647059, 0.   ]], dict, threshholds
                                    else:  # if fwd_pkts_payload_avg > 39.5
                                        dict['fwd_pkts_payload_avg'] = fwd_pkts_payload_avg
                                        threshholds.append(['fwd_pkts_payload_avg', '>', 39.5])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                else:  # if flow_pkts_per_sec > 90.42
                                    dict['flow_pkts_per_sec'] = flow_pkts_per_sec
                                    threshholds.append(['flow_pkts_per_sec', '>', 90.42])
                                    if bwd_pkts_payload_tot <= 151.0:
                                        dict['bwd_pkts_payload_tot'] = bwd_pkts_payload_tot
                                        threshholds.append(['bwd_pkts_payload_tot', '<=', 151.0])
                                        return [[0.5   , 0.    , 0.    , 0.    , 0.0625, 0.0625, 0.    , 0.    , 0.3125,  0.0625, 0.    , 0.    ]], dict, threshholds
                                    else:  # if bwd_pkts_payload_tot > 151.0
                                        dict['bwd_pkts_payload_tot'] = bwd_pkts_payload_tot
                                        threshholds.append(['bwd_pkts_payload_tot', '>', 151.0])
                                        return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                            else:  # if fwd_iat_tot > 778.91
                                dict['fwd_iat_tot'] = fwd_iat_tot
                                threshholds.append(['fwd_iat_tot', '>', 778.91])
                                if fwd_data_pkts_tot <= 3.5:
                                    dict['fwd_data_pkts_tot'] = fwd_data_pkts_tot
                                    threshholds.append(['fwd_data_pkts_tot', '<=', 3.5])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if fwd_data_pkts_tot > 3.5
                                    dict['fwd_data_pkts_tot'] = fwd_data_pkts_tot
                                    threshholds.append(['fwd_data_pkts_tot', '>', 3.5])
                                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
    else:  # if fwd_pkts_payload_min > 119.5
        dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
        threshholds.append(['fwd_pkts_payload_min', '>', 119.5])
        if fwd_pkts_payload_min <= 122.5:
            dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
            threshholds.append(['fwd_pkts_payload_min', '<=', 122.5])
            return [[0., 0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
        else:  # if fwd_pkts_payload_min > 122.5
            dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
            threshholds.append(['fwd_pkts_payload_min', '>', 122.5])
            if flow_duration <= 83.92:
                dict['flow_duration'] = flow_duration
                threshholds.append(['flow_duration', '<=', 83.92])
                if service <= 1.5:
                    dict['service'] = service
                    threshholds.append(['service', '<=', 1.5])
                    if id_orig_p <= 50143.5:
                        dict['id_orig_p'] = id_orig_p
                        threshholds.append(['id_orig_p', '<=', 50143.5])
                        if flow_pkts_payload_std <= 4.04:
                            dict['flow_pkts_payload_std'] = flow_pkts_payload_std
                            threshholds.append(['flow_pkts_payload_std', '<=', 4.04])
                            if flow_pkts_payload_avg <= 294.0:
                                dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                threshholds.append(['flow_pkts_payload_avg', '<=', 294.0])
                                if fwd_pkts_payload_max <= 263.0:
                                    dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                    threshholds.append(['fwd_pkts_payload_max', '<=', 263.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_pkts_payload_max > 263.0
                                    dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                    threshholds.append(['fwd_pkts_payload_max', '>', 263.0])
                                    if flow_duration <= 41.35:
                                        dict['flow_duration'] = flow_duration
                                        threshholds.append(['flow_duration', '<=', 41.35])
                                        return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                                    else:  # if flow_duration > 41.35
                                        dict['flow_duration'] = flow_duration
                                        threshholds.append(['flow_duration', '>', 41.35])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                            else:  # if flow_pkts_payload_avg > 294.0
                                dict['flow_pkts_payload_avg'] = flow_pkts_payload_avg
                                threshholds.append(['flow_pkts_payload_avg', '>', 294.0])
                                if fwd_pkts_payload_min <= 307.0:
                                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                                    threshholds.append(['fwd_pkts_payload_min', '<=', 307.0])
                                    return [[0.25, 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.  , 0.75, 0.  ]], dict, threshholds
                                else:  # if fwd_pkts_payload_min > 307.0
                                    dict['fwd_pkts_payload_min'] = fwd_pkts_payload_min
                                    threshholds.append(['fwd_pkts_payload_min', '>', 307.0])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if flow_pkts_payload_std > 4.04
                            dict['flow_pkts_payload_std'] = flow_pkts_payload_std
                            threshholds.append(['flow_pkts_payload_std', '>', 4.04])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                    else:  # if id_orig_p > 50143.5
                        dict['id_orig_p'] = id_orig_p
                        threshholds.append(['id_orig_p', '>', 50143.5])
                        if flow_pkts_payload_min <= 168.5:
                            dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                            threshholds.append(['flow_pkts_payload_min', '<=', 168.5])
                            return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                        else:  # if flow_pkts_payload_min > 168.5
                            dict['flow_pkts_payload_min'] = flow_pkts_payload_min
                            threshholds.append(['flow_pkts_payload_min', '>', 168.5])
                            if fwd_pkts_payload_tot <= 519.0:
                                dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                                threshholds.append(['fwd_pkts_payload_tot', '<=', 519.0])
                                if fwd_iat_std <= 267529.22:
                                    dict['fwd_iat_std'] = fwd_iat_std
                                    threshholds.append(['fwd_iat_std', '<=', 267529.22])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                                else:  # if fwd_iat_std > 267529.22
                                    dict['fwd_iat_std'] = fwd_iat_std
                                    threshholds.append(['fwd_iat_std', '>', 267529.22])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                            else:  # if fwd_pkts_payload_tot > 519.0
                                dict['fwd_pkts_payload_tot'] = fwd_pkts_payload_tot
                                threshholds.append(['fwd_pkts_payload_tot', '>', 519.0])
                                if idle_std <= 86881.35:
                                    dict['idle_std'] = idle_std
                                    threshholds.append(['idle_std', '<=', 86881.35])
                                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                                else:  # if idle_std > 86881.35
                                    dict['idle_std'] = idle_std
                                    threshholds.append(['idle_std', '>', 86881.35])
                                    if fwd_pkts_payload_max <= 627.5:
                                        dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                        threshholds.append(['fwd_pkts_payload_max', '<=', 627.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
                                    else:  # if fwd_pkts_payload_max > 627.5
                                        dict['fwd_pkts_payload_max'] = fwd_pkts_payload_max
                                        threshholds.append(['fwd_pkts_payload_max', '>', 627.5])
                                        return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1., 0.]], dict, threshholds
                else:  # if service > 1.5
                    dict['service'] = service
                    threshholds.append(['service', '>', 1.5])
                    if fwd_subflow_bytes <= 141.0:
                        dict['fwd_subflow_bytes'] = fwd_subflow_bytes
                        threshholds.append(['fwd_subflow_bytes', '<=', 141.0])
                        if active_avg <= 4022701.88:
                            dict['active_avg'] = active_avg
                            threshholds.append(['active_avg', '<=', 4022701.88])
                            if flow_iat_avg <= 1005498.5:
                                dict['flow_iat_avg'] = flow_iat_avg
                                threshholds.append(['flow_iat_avg', '<=', 1005498.5])
                                return [[0.   , 0.   , 0.   , 0.   , 0.66666667, 0.   ,  0.   , 0.   , 0.33333333, 0.   , 0.   , 0.   ]], dict, threshholds
                            else:  # if flow_iat_avg > 1005498.5
                                dict['flow_iat_avg'] = flow_iat_avg
                                threshholds.append(['flow_iat_avg', '>', 1005498.5])
                                return [[0., 0., 0., 0., 0., 0., 0., 0., 1., 0., 0., 0.]], dict, threshholds
                        else:  # if active_avg > 4022701.88
                            dict['active_avg'] = active_avg
                            threshholds.append(['active_avg', '>', 4022701.88])
                            return [[0., 1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                    else:  # if fwd_subflow_bytes > 141.0
                        dict['fwd_subflow_bytes'] = fwd_subflow_bytes
                        threshholds.append(['fwd_subflow_bytes', '>', 141.0])
                        if flow_iat_std <= 3321042.75:
                            dict['flow_iat_std'] = flow_iat_std
                            threshholds.append(['flow_iat_std', '<=', 3321042.75])
                            return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                        else:  # if flow_iat_std > 3321042.75
                            dict['flow_iat_std'] = flow_iat_std
                            threshholds.append(['flow_iat_std', '>', 3321042.75])
                            return [[0., 0., 0., 0., 1., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
            else:  # if flow_duration > 83.92
                dict['flow_duration'] = flow_duration
                threshholds.append(['flow_duration', '>', 83.92])
                if fwd_pkts_tot <= 14.5:
                    dict['fwd_pkts_tot'] = fwd_pkts_tot
                    threshholds.append(['fwd_pkts_tot', '<=', 14.5])
                    return [[1., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0.]], dict, threshholds
                else:  # if fwd_pkts_tot > 14.5
                    dict['fwd_pkts_tot'] = fwd_pkts_tot
                    threshholds.append(['fwd_pkts_tot', '>', 14.5])
                    return [[0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 0., 1.]], dict, threshholds
