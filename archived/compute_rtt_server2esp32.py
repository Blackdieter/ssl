import re
from collections import defaultdict
import pandas as pd

CSV = "wiresharklogrouter.csv"
# Define roles - support multiple possible servers
SERVERS = ["52.28.241.134", "3.64.218.55"]  # add other brokers here
ESP = "192.168.137.174"

# Load
df = pd.read_csv(CSV)

# Parse time to seconds since midnight
df['time_dt'] = pd.to_datetime(df['Time'], format='%H:%M:%S.%f')
df['ts'] = df['time_dt'].dt.hour * 3600 + df['time_dt'].dt.minute * 60 + df['time_dt'].dt.second + df['time_dt'].dt.microsecond / 1e6

# Extract events for both directions
pubs_srv_to_esp = []   # server -> esp publishes
pubs_esp_to_srv = []   # esp -> server publishes
ack_events = []        # all publish acks

for idx, row in df.iterrows():
    info = str(row['Info'])
    src = str(row['Source'])
    dst = str(row['Destination'])
    ts = float(row['ts'])
    timestr = row['Time']

    # find all Publish Message ids in this row
    for m in re.finditer(r'Publish Message \(id=(\d+)\)', info):
        pid = int(m.group(1))
        if src in SERVERS and dst == ESP:
            pubs_srv_to_esp.append({'packet_id': pid, 'publish_time': ts, 'publish_time_str': timestr, 'row_idx': idx})
        elif src == ESP and dst in SERVERS:
            pubs_esp_to_srv.append({'packet_id': pid, 'publish_time': ts, 'publish_time_str': timestr, 'row_idx': idx})

    # find all Publish Ack ids (mark direction)
    for m in re.finditer(r'Publish Ack \(id=(\d+)\)', info):
        pid = int(m.group(1))
        if src == ESP and dst in SERVERS:
            direction = 'esp->server'
        elif src in SERVERS and dst == ESP:
            direction = 'server->esp'
        else:
            direction = 'other'
        ack_events.append({'packet_id': pid, 'ack_time': ts, 'ack_time_str': timestr, 'row_idx': idx, 'direction': direction})

print(f"Found {len(pubs_srv_to_esp)} server->esp publishes, {len(pubs_esp_to_srv)} esp->server publishes and {len(ack_events)} publish-ack events (servers={SERVERS})")

# Group ACKs by packet id and mark unused
acks_by_pid = defaultdict(list)
for a in ack_events:
    a_copy = dict(a)
    a_copy['used'] = False
    acks_by_pid[a['packet_id']].append(a_copy)

# matching helper
def match_publishes(pubs_list, prefer_ack_dir):
    """Match a list of publish events to ack_events (acks_by_pid shared); prefer ack direction prefer_ack_dir."""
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

# Match server->esp publishes (prefer ACKs from esp->server)
srv_matches, srv_unmatched = match_publishes(pubs_srv_to_esp, prefer_ack_dir='esp->server')
# Match esp->server publishes (prefer ACKs from server->esp)
esp_matches, esp_unmatched = match_publishes(pubs_esp_to_srv, prefer_ack_dir='server->esp')

# Summaries
s_df = pd.DataFrame(srv_matches)
e_df = pd.DataFrame(esp_matches)
print(f"Server->ESP: {len(s_df)} publishes matched, unmatched={srv_unmatched}")
print(f"ESP->Server: {len(e_df)} publishes matched, unmatched={esp_unmatched}")

# ACK direction breakdown
total_acks = sum(len(v) for v in acks_by_pid.values())
ack_dir_counts = defaultdict(int)
for lst in acks_by_pid.values():
    for a in lst:
        ack_dir_counts[a['direction']] += 1
print(f"Total ACKs: {total_acks}, by direction: {dict(ack_dir_counts)}")

# Count used vs unused ACKs
used_acks = 0
unused_acks = 0
unused_acks_list = []
for pid, lst in acks_by_pid.items():
    for a in lst:
        if a.get('used'):
            used_acks += 1
        else:
            unused_acks += 1
            unused_acks_list.append({'packet_id': pid, 'ack_time': a['ack_time'], 'ack_time_str': a['ack_time_str'], 'direction': a['direction'], 'row_idx': a['row_idx']})
print(f"ACKs used: {used_acks}, unused: {unused_acks}")

# Per-packet-id summary
pids = sorted(set([r['packet_id'] for r in pubs_srv_to_esp] + [r['packet_id'] for r in pubs_esp_to_srv] + list(acks_by_pid.keys())))
rows = []
for pid in pids:
    srv_pub_count = sum(1 for r in pubs_srv_to_esp if r['packet_id'] == pid)
    esp_pub_count = sum(1 for r in pubs_esp_to_srv if r['packet_id'] == pid)
    ack_count = len(acks_by_pid.get(pid, []))
    ack_used = sum(1 for a in acks_by_pid.get(pid, []) if a.get('used'))
    rows.append({'packet_id': pid, 'srv_pub_count': srv_pub_count, 'esp_pub_count': esp_pub_count, 'ack_count': ack_count, 'ack_used': ack_used})
per_pid_df = pd.DataFrame(rows)
per_pid_df.to_csv('per_pid_summary.csv', index=False)
print(f"Per-pid summary saved to per_pid_summary.csv (rows={len(per_pid_df)})")

# Unmatched publishes
unmatched_srv = s_df[s_df['rtt_s'].isna()]
unmatched_esp = e_df[e_df['rtt_s'].isna()]
unmatched_srv.to_csv('unmatched_server_to_esp.csv', index=False)
unmatched_esp.to_csv('unmatched_esp_to_server.csv', index=False)
print(f"Saved unmatched publishes: server->esp {len(unmatched_srv)}, esp->server {len(unmatched_esp)}")

# Save unused ACKs for inspection
if unused_acks_list:
    pd.DataFrame(unused_acks_list).to_csv('unused_acks.csv', index=False)
    print(f"Saved {len(unused_acks_list)} unused ACKs to unused_acks.csv (sample rows below):\n", pd.DataFrame(unused_acks_list).head(10))
else:
    print("No unused ACKs")

# Stats per direction
def print_stats(df_, label):
    rtts = df_['rtt_ms'].dropna().astype(float)
    if len(rtts):
        print(f"{label}: RTT count={len(rtts)}, mean={rtts.mean():.3f} ms, p95={rtts.quantile(0.95):.3f} ms, max={rtts.max():.3f} ms")
    else:
        print(f"{label}: No RTTs computed")

print_stats(s_df, 'Server->ESP')
print_stats(e_df, 'ESP->Server')

# Save detailed CSVs
s_df.to_csv('rtt_server_to_esp32.csv', index=False)
e_df.to_csv('rtt_esp32_to_server.csv', index=False)

# Combined
combined = pd.concat([s_df.assign(direction='server->esp'), e_df.assign(direction='esp->server')], ignore_index=True)
combined.to_csv('rtt_both_directions.csv', index=False)
print('Saved per-publish RTTs to rtt_server_to_esp32.csv, rtt_esp32_to_server.csv and rtt_both_directions.csv')
