import time
import joblib
# import socket
import threading
from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
# from sklearn.ensemble import RandomForestClassifier
# from sklearn.preprocessing import StandardScaler
import numpy as np
import pandas as pd
import csv
from datetime import datetime
import requests

# Load model
def load_model():
    global trained_model, scaler
    trained_model = joblib.load("random_forest_model_17f.pkl")

feature_window = 5  # seconds
packet_data = []
detection_log = []
trained_model = None
scaler = None

flow_stats = defaultdict(lambda: {
    'timestamps': [],
    'lengths': [],
    'directions': [],
    'tcp_windows': [],
    'hdr_lengths': [],
})

def get_flow_key(pkt):
    if IP in pkt:
        proto = 'TCP' if TCP in pkt else 'UDP' if UDP in pkt else 'OTHER'
        src = pkt[IP].src
        dst = pkt[IP].dst
        sport = pkt.sport if (TCP in pkt or UDP in pkt) else 0
        dport = pkt.dport if (TCP in pkt or UDP in pkt) else 0
        return (src, dst, sport, dport, proto)
    return None

def extract_features_from_flows():
    global flow_stats

    for flow, stats in list(flow_stats.items()):
        timestamps = stats['timestamps']
        lengths = stats['lengths']
        directions = stats['directions']
        tcp_windows = stats['tcp_windows']
        hdr_lengths = stats['hdr_lengths']

        # Determine direction reference (e.g., first packet is fwd)
        if not directions:
            continue
        fwd_dir = directions[0]  # True if forward, False if backward

        # Filter forward and backward
        fwd_times = [timestamps[i] for i in range(len(directions)) if directions[i] == fwd_dir]
        fwd_lengths = [lengths[i] for i in range(len(directions)) if directions[i] == fwd_dir]
        bwd_lengths = [lengths[i] for i in range(len(directions)) if directions[i] != fwd_dir]

        # Feature calculation
        dest_port = flow[3]  # destination port

        fwd_iats = np.diff(fwd_times) if len(fwd_times) > 1 else [0]
        fwd_iat_total = sum(fwd_iats)
        fwd_iat_mean = np.mean(fwd_iats)
        fwd_iat_std = np.std(fwd_iats)

        fwd_pkt_len_max = max(fwd_lengths) if fwd_lengths else 0
        fwd_pkt_len_mean = np.mean(fwd_lengths) if fwd_lengths else 0
        fwd_pkt_len_std = np.std(fwd_lengths) if fwd_lengths else 0

        bwd_pkt_len_max = max(bwd_lengths) if bwd_lengths else 0
        bwd_pkt_len_min = min(bwd_lengths) if bwd_lengths else 0

        total_len_fwd_pkts = sum(fwd_lengths)
        avg_fwd_seg_size = total_len_fwd_pkts / len(fwd_lengths) if fwd_lengths else 0

        init_win_bytes_fwd = tcp_windows[0] if tcp_windows else 0
        subflow_fwd_pkts = len(fwd_lengths)
        subflow_fwd_bytes = total_len_fwd_pkts

        act_data_pkt_fwd = sum(1 for l in fwd_lengths if l > 0)
        fwd_header_len = sum(hdr_lengths) if hdr_lengths else 0

        # Feature vector
        feature_vector = [
            fwd_iat_total, fwd_iat_mean, fwd_iat_std, dest_port, fwd_pkt_len_max,
            avg_fwd_seg_size, total_len_fwd_pkts, init_win_bytes_fwd, subflow_fwd_pkts,
            subflow_fwd_bytes, act_data_pkt_fwd, fwd_pkt_len_mean, fwd_pkt_len_std,
            bwd_pkt_len_max, bwd_pkt_len_min, fwd_iat_total, fwd_header_len
        ]

        # Scale and predict
        # X = scaler.transform([feature_vector])
        label = trained_model.predict([feature_vector])[0]

        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        print(f"[{timestamp}] Detection Result for Flow {flow}: {'DDoS ATTACK' if label == 1 else 'Normal'}")
        detection_log.append((timestamp, flow, label))
        log_detection_result(flow, label)

    flow_stats.clear()

def process_packet(pkt):
    global flow_stats

    if IP in pkt and (TCP in pkt or UDP in pkt):
        flow_key = get_flow_key(pkt)
        if not flow_key:
            return

        direction = True  # Assume initial direction is forward
        if flow_key not in flow_stats:
            flow_stats[flow_key]['initial_src'] = pkt[IP].src

        if pkt[IP].src != flow_stats[flow_key]['initial_src']:
            direction = False  # backward

        flow_stats[flow_key]['timestamps'].append(time.time())
        flow_stats[flow_key]['lengths'].append(len(pkt))
        flow_stats[flow_key]['directions'].append(direction)
        if TCP in pkt:
            flow_stats[flow_key]['tcp_windows'].append(pkt[TCP].window)
        ip_len = pkt[IP].ihl * 4  # header length in bytes
        l4_len = pkt[TCP].dataofs * 4 if TCP in pkt else 0
        flow_stats[flow_key]['hdr_lengths'].append(ip_len + l4_len)

def log_detection_result(flow, label, logfile='ddos_detection_log.csv'):
    """
    Logs the detection result to a CSV file.
    """
    row = [
        datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        flow[0],  # src IP
        flow[1],  # dst IP
        flow[2],  # src port
        flow[3],  # dst port
        flow[4],  # protocol
        label     # prediction result
    ]

    # Save to CSV
    with open(logfile, 'a', newline='') as file:
        writer = csv.writer(file)
        writer.writerow(row)

    # Send to dashboard
    try:
        json_row = [str(x) for x in row]
        requests.post('http://127.0.0.1:5000/add_log', json={'row': json_row})
        print(f"[INFO] Sent log to dashboard: {json_row}")
    except Exception as e:
        print(f"[ERROR] Could not send to dashboard: {e}")

def detection_loop():
    while True:
        time.sleep(feature_window)
        extract_features_from_flows()

# ----------------------------
# Main Function
# ----------------------------
def main():
    print("[INFO] Loading model...")
    load_model()
    print("[INFO] Starting packet capture...")
    threading.Thread(target=detection_loop, daemon=True).start()
    sniff(prn=process_packet, store=False)

if __name__ == "__main__":
    main()