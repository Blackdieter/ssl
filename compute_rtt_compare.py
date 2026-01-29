import re
import os
from collections import defaultdict
import pandas as pd
import matplotlib.pyplot as plt
import numpy as np

# Config
OUT_DIR = os.path.join("deep_analysis")
os.makedirs(OUT_DIR, exist_ok=True)
ROUTER_CSV = os.path.join(".", "wiresharklogrouter.csv")
ESP_CSV = os.path.join(".", "wiresharklogesp.csv")
SERVERS = ["52.28.241.134", "3.64.218.55"]  # possible brokers
ESP = "192.168.137.174"

# Utility: parse CSV into publish/ack lists

def load_events(csv_path):
    df = pd.read_csv(csv_path)
    df['time_dt'] = pd.to_datetime(df['Time'], format='%H:%M:%S.%f')
    df['ts'] = df['time_dt'].dt.hour * 3600 + df['time_dt'].dt.minute * 60 + df['time_dt'].dt.second + df['time_dt'].dt.microsecond / 1e6

    pubs_srv_to_esp = []
    pubs_esp_to_srv = []
    ack_events = []

    for idx, row in df.iterrows():
        info = str(row['Info'])
        src = str(row['Source'])
        dst = str(row['Destination'])
        ts = float(row['ts'])
        timestr = row['Time']

        for m in re.finditer(r'Publish Message \(id=(\d+)\)', info):
            pid = int(m.group(1))
            if src in SERVERS and dst == ESP:
                pubs_srv_to_esp.append({'packet_id': pid, 'publish_time': ts, 'publish_time_str': timestr, 'row_idx': idx})
            elif src == ESP and dst in SERVERS:
                pubs_esp_to_srv.append({'packet_id': pid, 'publish_time': ts, 'publish_time_str': timestr, 'row_idx': idx})

        for m in re.finditer(r'Publish Ack \(id=(\d+)\)', info):
            pid = int(m.group(1))
            if src == ESP and dst in SERVERS:
                direction = 'esp->server'
            elif src in SERVERS and dst == ESP:
                direction = 'server->esp'
            else:
                direction = 'other'
            ack_events.append({'packet_id': pid, 'ack_time': ts, 'ack_time_str': timestr, 'row_idx': idx, 'direction': direction})

    return pubs_srv_to_esp, pubs_esp_to_srv, ack_events


# Matching function (uses acks_by_pid passed in)

def match_publishes(pubs_list, acks_by_pid, prefer_ack_dir):
    matched = []
    unmatched = 0
    pubs_by_pid = defaultdict(list)
    for e in pubs_list:
        pubs_by_pid[e['packet_id']].append(e)

    for pid in sorted(pubs_by_pid.keys()):
        pubs = sorted(pubs_by_pid[pid], key=lambda x: x['publish_time'])
        acks = sorted(acks_by_pid.get(pid, []), key=lambda x: x['ack_time'])

        for pub in pubs:
            chosen = None
            # 1) earliest unused ack >= pub with preferred direction
            for a in acks:
                if not a['used'] and a['ack_time'] >= pub['publish_time'] and a['direction'] == prefer_ack_dir:
                    chosen = a
                    break
            # 2) earliest unused ack >= pub (any direction)
            if chosen is None:
                for a in acks:
                    if not a['used'] and a['ack_time'] >= pub['publish_time']:
                        chosen = a
                        break
            # 3) fallback: nearest unused ack by absolute time (prefer preferred direction)
            if chosen is None:
                min_a = None
                min_dt = float('inf')
                for a in acks:
                    if not a['used']:
                        dt = abs(a['ack_time'] - pub['publish_time'])
                        bias = 0.0 if a['direction'] == prefer_ack_dir else 0.000001
                        if dt + bias < min_dt:
                            min_dt = dt + bias
                            min_a = a
                chosen = min_a

            if chosen is not None:
                chosen['used'] = True
                rtt = chosen['ack_time'] - pub['publish_time']
                matched.append({'packet_id': pid,
                                'publish_time': pub['publish_time'],
                                'publish_time_str': pub['publish_time_str'],
                                'ack_time': chosen['ack_time'],
                                'ack_time_str': chosen['ack_time_str'],
                                'ack_direction': chosen['direction'],
                                'rtt_s': rtt,
                                'rtt_ms': rtt * 1000.0})
            else:
                unmatched += 1
                matched.append({'packet_id': pid,
                                'publish_time': pub['publish_time'],
                                'publish_time_str': pub['publish_time_str'],
                                'ack_time': None,
                                'ack_time_str': None,
                                'ack_direction': None,
                                'rtt_s': None,
                                'rtt_ms': None})
    return matched, unmatched


# Process one log file and write results to out_dir with prefix

def process_log(csv_path, prefix):
    pubs_srv_to_esp, pubs_esp_to_srv, ack_events = load_events(csv_path)
    acks_by_pid = defaultdict(list)
    for a in ack_events:
        a_copy = dict(a)
        a_copy['used'] = False
        acks_by_pid[a['packet_id']].append(a_copy)

    srv_matches, srv_unmatched = match_publishes(pubs_srv_to_esp, acks_by_pid, prefer_ack_dir='esp->server')
    esp_matches, esp_unmatched = match_publishes(pubs_esp_to_srv, acks_by_pid, prefer_ack_dir='server->esp')

    s_df = pd.DataFrame(srv_matches)
    e_df = pd.DataFrame(esp_matches)

    # Save per-log results
    s_out = os.path.join(OUT_DIR, f"{prefix}_rtt_server_to_esp.csv")
    e_out = os.path.join(OUT_DIR, f"{prefix}_rtt_esp_to_server.csv")
    s_df.to_csv(s_out, index=False)
    e_df.to_csv(e_out, index=False)

    # diagnostics
    total_acks = sum(len(v) for v in acks_by_pid.values())
    ack_dir_counts = defaultdict(int)
    for lst in acks_by_pid.values():
        for a in lst:
            ack_dir_counts[a['direction']] += 1

    used_acks = sum(1 for lst in acks_by_pid.values() for a in lst if a.get('used'))
    unused_acks = total_acks - used_acks

    print(f"Processed {csv_path}: {len(s_df)} server->esp publishes matched, unmatched={srv_unmatched}; {len(e_df)} esp->server publishes matched, unmatched={esp_unmatched}")
    print(f"  ACKs: total={total_acks}, used={used_acks}, unused={unused_acks}, by_dir={dict(ack_dir_counts)}")

    # save unused acks and per-pid summary for this log
    unused = []
    for pid, lst in acks_by_pid.items():
        for a in lst:
            if not a.get('used'):
                unused.append({'packet_id': pid, 'ack_time': a['ack_time'], 'ack_time_str': a['ack_time_str'], 'direction': a['direction'], 'row_idx': a['row_idx']})
    if unused:
        pd.DataFrame(unused).to_csv(os.path.join(OUT_DIR, f"{prefix}_unused_acks.csv"), index=False)

    pids = sorted(set([r['packet_id'] for r in pubs_srv_to_esp] + [r['packet_id'] for r in pubs_esp_to_srv] + list(acks_by_pid.keys())))
    rows = []
    for pid in pids:
        rows.append({'packet_id': pid,
                     'srv_pub_count': sum(1 for r in pubs_srv_to_esp if r['packet_id'] == pid),
                     'esp_pub_count': sum(1 for r in pubs_esp_to_srv if r['packet_id'] == pid),
                     'ack_count': len(acks_by_pid.get(pid, [])),
                     'ack_used': sum(1 for a in acks_by_pid.get(pid, []) if a.get('used'))})
    pd.DataFrame(rows).to_csv(os.path.join(OUT_DIR, f"{prefix}_per_pid_summary.csv"), index=False)

    return s_df, e_df


# Pair RTT lists per packet-id and compute deltas

def compute_deltas(df_router, df_esp, direction_label):
    # group rtts by packet_id in order
    r_by_pid = defaultdict(list)
    for _, r in df_router.dropna(subset=['rtt_ms']).iterrows():
        r_by_pid[int(r['packet_id'])].append(r['rtt_ms'])
    e_by_pid = defaultdict(list)
    for _, r in df_esp.dropna(subset=['rtt_ms']).iterrows():
        e_by_pid[int(r['packet_id'])].append(r['rtt_ms'])

    rows = []
    for pid in sorted(set(list(r_by_pid.keys()) + list(e_by_pid.keys()))):
        r_list = r_by_pid.get(pid, [])
        e_list = e_by_pid.get(pid, [])
        k = min(len(r_list), len(e_list))
        for i in range(k):
            rtt_router = r_list[i]
            rtt_esp = e_list[i]
            rows.append({'packet_id': pid, 'index': i, 'rtt_router_ms': rtt_router, 'rtt_esp_ms': rtt_esp, 'delta_ms': rtt_esp - rtt_router})
    df_delta = pd.DataFrame(rows)
    outp = os.path.join(OUT_DIR, f"delta_{direction_label}.csv")
    df_delta.to_csv(outp, index=False)
    print(f"Saved {len(df_delta)} delta entries to {outp}")
    return df_delta


# === Run processing ===
router_s_df, router_e_df = process_log(ROUTER_CSV, 'router')
esp_s_df, esp_e_df = process_log(ESP_CSV, 'esp')

# Compute deltas for both directions
# For publishes where both router and esp captures have rtt measurements
print('\nComputing deltas for server->esp (publish from server)')
delta_srv = compute_deltas(router_s_df, esp_s_df, 'server_to_esp')
print('Computing deltas for esp->server (publish from esp)')
delta_esp = compute_deltas(router_e_df, esp_e_df, 'esp_to_server')

# Summary stats for deltas
def delta_stats(df, label):
    arr = df['delta_ms'].dropna().astype(float)
    if len(arr):
        print(f"{label}: count={len(arr)}, mean={arr.mean():.3f} ms, p95={arr.quantile(0.95):.3f} ms, max={arr.max():.3f} ms")
    else:
        print(f"{label}: no deltas computed")

delta_stats(delta_srv, 'delta server->esp')
delta_stats(delta_esp, 'delta esp->server')

# Plotting
print('\nPlotting...')

# First, plot RTT histograms for router and ESP
fig1, axs1 = plt.subplots(2, 2, figsize=(12, 8))

# Router RTT
if not router_s_df.empty and 'rtt_ms' in router_s_df.columns:
    rtts = router_s_df['rtt_ms'].dropna()
    if len(rtts) > 0:
        axs1[0, 0].hist(rtts, bins=50, alpha=0.7, color='blue')
        axs1[0, 0].set_title(f'Router RTT Server->ESP\nMin: {rtts.min():.2f} ms, Max: {rtts.max():.2f} ms, Avg: {rtts.mean():.2f} ms')
        axs1[0, 0].set_xlabel('RTT (ms)')
        axs1[0, 0].set_ylabel('Frequency')
        axs1[0, 0].grid(True)

if not router_e_df.empty and 'rtt_ms' in router_e_df.columns:
    rtts = router_e_df['rtt_ms'].dropna()
    if len(rtts) > 0:
        axs1[0, 1].hist(rtts, bins=50, alpha=0.7, color='red')
        axs1[0, 1].set_title(f'Router RTT ESP->Server\nMin: {rtts.min():.2f} ms, Max: {rtts.max():.2f} ms, Avg: {rtts.mean():.2f} ms')
        axs1[0, 1].set_xlabel('RTT (ms)')
        axs1[0, 1].set_ylabel('Frequency')
        axs1[0, 1].grid(True)

# ESP RTT
if not esp_s_df.empty and 'rtt_ms' in esp_s_df.columns:
    rtts = esp_s_df['rtt_ms'].dropna()
    if len(rtts) > 0:
        axs1[1, 0].hist(rtts, bins=50, alpha=0.7, color='green')
        axs1[1, 0].set_title(f'ESP RTT Server->ESP\nMin: {rtts.min():.2f} ms, Max: {rtts.max():.2f} ms, Avg: {rtts.mean():.2f} ms')
        axs1[1, 0].set_xlabel('RTT (ms)')
        axs1[1, 0].set_ylabel('Frequency')
        axs1[1, 0].grid(True)

if not esp_e_df.empty and 'rtt_ms' in esp_e_df.columns:
    rtts = esp_e_df['rtt_ms'].dropna()
    if len(rtts) > 0:
        axs1[1, 1].hist(rtts, bins=50, alpha=0.7, color='orange')
        axs1[1, 1].set_title(f'ESP RTT ESP->Server\nMin: {rtts.min():.2f} ms, Max: {rtts.max():.2f} ms, Avg: {rtts.mean():.2f} ms')
        axs1[1, 1].set_xlabel('RTT (ms)')
        axs1[1, 1].set_ylabel('Frequency')
        axs1[1, 1].grid(True)

plt.tight_layout()
plt.show()

# Histogram for delta RTT
fig, axs = plt.subplots(1, 2, figsize=(12, 5))

# Server to ESP delta
deltas_srv = delta_srv['delta_ms'].dropna()
if len(deltas_srv) > 0:
    min_val = deltas_srv.min()
    max_val = deltas_srv.max()
    avg_val = deltas_srv.mean()
    axs[0].hist(deltas_srv, bins=50, alpha=0.7, color='blue')
    axs[0].set_title(f'Delta RTT Server->ESP\nMin: {min_val:.2f} ms, Max: {max_val:.2f} ms, Avg: {avg_val:.2f} ms')
    axs[0].set_xlabel('Delta RTT (ms)')
    axs[0].set_ylabel('Frequency')
    axs[0].grid(True)

# ESP to Server delta
deltas_esp = delta_esp['delta_ms'].dropna()
if len(deltas_esp) > 0:
    min_val = deltas_esp.min()
    max_val = deltas_esp.max()
    avg_val = deltas_esp.mean()
    axs[1].hist(deltas_esp, bins=50, alpha=0.7, color='red')
    axs[1].set_title(f'Delta RTT ESP->Server\nMin: {min_val:.2f} ms, Max: {max_val:.2f} ms, Avg: {avg_val:.2f} ms')
    axs[1].set_xlabel('Delta RTT (ms)')
    axs[1].set_ylabel('Frequency')
    axs[1].grid(True)

plt.tight_layout()
plt.show()

# Bar chart for publish and ack statistics
fig, ax = plt.subplots(figsize=(12, 8))

# Load per_pid_summary for router and esp
router_per_pid = pd.read_csv(os.path.join(OUT_DIR, 'router_per_pid_summary.csv'))
esp_per_pid = pd.read_csv(os.path.join(OUT_DIR, 'esp_per_pid_summary.csv'))

# For each direction and location
directions = ['srv_pub_count', 'esp_pub_count']  # server->esp pubs, esp->server pubs
labels = ['Server->ESP', 'ESP->Server']

data = []
for loc, df in [('Router', router_per_pid), ('ESP', esp_per_pid)]:
    for dir_label, pub_col in zip(labels, directions):
        pub_pids = df[df[pub_col] > 0]
        total_pubs = pub_pids[pub_col].sum()
        unique_pub_ids = pub_pids['packet_id'].nunique()
        unique_ack_ids = pub_pids[pub_pids['ack_used'] > 0]['packet_id'].nunique()
        data.append((loc, dir_label, total_pubs, unique_pub_ids, unique_ack_ids))
        print(f'{loc} {dir_label}: total_pubs={total_pubs}, unique_pub_ids={unique_pub_ids}, unique_ack_ids={unique_ack_ids}')

# Prepare for grouped bars
groups = [f'{loc}\n{dir}' for loc, dir, _, _, _ in data]
metrics = ['Total Publishes', 'Unique Pub IDs', 'Unique Ack IDs']
colors = ['blue', 'green', 'red']

x = np.arange(len(groups))
width = 0.25

for i, metric in enumerate(metrics):
    values = [d[i+2] for d in data]  # total_pubs, unique_pub_ids, unique_ack_ids
    total_pubs_list = [d[2] for d in data]  # total_pubs for each group
    bars = ax.bar(x + i*width, values, width, label=metric, color=colors[i], alpha=0.7)
    # Add numbers and percentages on bars
    for bar, val, total_pub in zip(bars, values, total_pubs_list):
        pct = (val / total_pub * 100) if total_pub > 0 else 0
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + max(values)*0.01, 
                f'{int(val)}\n({pct:.1f}%)', 
                ha='center', va='bottom', fontsize=8, fontweight='bold')

ax.set_xlabel('Location and Direction')
ax.set_ylabel('Count')
ax.set_title('Publish and Ack Statistics by Location and Direction')
ax.set_xticks(x + width)
ax.set_xticklabels(groups)
ax.legend()
ax.grid(True, axis='y')

plt.tight_layout()
plt.show()

print('Done')