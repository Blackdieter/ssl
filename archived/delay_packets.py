from scapy.all import rdpcap, IP, TCP, UDP, Raw
from hashlib import sha1
from tqdm import tqdm
import matplotlib.pyplot as plt
import numpy as np
from datetime import datetime
from sklearn.ensemble import RandomForestRegressor

# ========================
# CONFIG
# ========================
PCAP_ROUTER = "router_qos2.pcap"
PCAP_ESP32  = "esp_qos2.pcap"

ESP_IP = "192.168.137.174"
SERVER_IPS = ["52.28.241.134", "3.64.218.55"]

MIN_DELAY = -40
MAX_DELAY = 50.0

THROUGHPUT_BIN = 0.2   # seconds (0.1 = 100ms, 0.01 = 10ms)

# ========================
# PACKET SIGNATURE
# ========================
def tcp_signature(pkt):
    if IP in pkt and TCP in pkt:
        ip = pkt[IP]
        tcp = pkt[TCP]
        flags = tcp.flags
        seq = tcp.seq
        payload_hash = None
        if Raw in pkt:
            payload = pkt[Raw].load
            payload_hash = sha1(payload).hexdigest()[:16]
        return (
            ip.src,
            ip.dst,
            tcp.sport,
            tcp.dport,
            seq,
            flags,
            payload_hash
        )
    return None

# ========================
# LOAD PCAPS
# ========================
print("[*] Loading PCAPs...")
router_pkts = rdpcap(PCAP_ROUTER)
esp_pkts    = rdpcap(PCAP_ESP32)

# ========================
# INDEX ROUTER PACKETS
# ========================
print("[*] Indexing router packets...")
router_index = {}

for pkt in router_pkts:
    sig = tcp_signature(pkt)
    if sig:
        router_index.setdefault(sig, []).append(pkt.time)

# ========================
# MATCH & CALCULATE DELAY
# ========================
print("[*] Matching packets...")
delays_esp_send = []
delays_esp_recv = []
timestamps_esp_send = []
timestamps_esp_recv = []

delays_ack_send = []
delays_ack_recv = []
timestamps_ack_send = []
timestamps_ack_recv = []

for pkt in tqdm(esp_pkts):
    sig = tcp_signature(pkt)
    if sig and sig in router_index:
        t_esp = pkt.time
        src_ip = sig[0]
        flags = sig[5]

        for i, t_router in enumerate(router_index[sig]):
            delay = t_esp - t_router if src_ip in SERVER_IPS else t_router - t_esp
            if MIN_DELAY < delay < MAX_DELAY:
                delay_ms = delay * 1000
                if src_ip == ESP_IP:
                    delays_esp_send.append(float(delay_ms))
                    timestamps_esp_send.append(float(t_router if src_ip in SERVER_IPS else t_esp))
                    if flags == 0x10:
                        delays_ack_send.append(float(delay_ms))
                        timestamps_ack_send.append(float(t_router if src_ip in SERVER_IPS else t_esp))
                elif src_ip in SERVER_IPS:
                    delays_esp_recv.append(float(delay_ms))
                    timestamps_esp_recv.append(float(t_router))
                    if flags == 0x10:
                        delays_ack_recv.append(float(delay_ms))
                        timestamps_ack_recv.append(float(t_router))
                router_index[sig].pop(i)
                break

# ========================
# COUNT TOTAL PACKETS
# ========================
total_esp_send = sum(1 for pkt in esp_pkts if IP in pkt and pkt[IP].src == ESP_IP)
total_router_send = sum(1 for pkt in router_pkts if IP in pkt and pkt[IP].src in SERVER_IPS)
loss_esp_send = total_esp_send - len(delays_esp_send)
loss_esp_recv = total_router_send - len(delays_esp_recv)

# ========================
# STATISTICS
# ========================
def print_stats(delays, name, loss, total):
    loss_percent = (loss / total * 100) if total > 0 else 0
    print(f"\n===== {name} STATISTICS =====")
    print(f"Total packets   : {total}")
    print(f"Matched packets : {len(delays)}")
    print(f"Packet loss     : {loss} ({loss_percent:.1f}%)")
    if delays:
        print(f"Min delay       : {min(delays):.3f} ms")
        print(f"Max delay       : {max(delays):.3f} ms")
        print(f"Avg delay       : {sum(delays)/len(delays):.3f} ms")
        if len(delays) > 1:
            jitter = np.std(delays)
            print(f"Jitter (std)    : {jitter:.3f} ms")
        else:
            print("Jitter (std)    : N/A")
    else:
        print("No matched packets")

print_stats(delays_esp_send, "ESP32 Send", loss_esp_send, total_esp_send)
print_stats(delays_esp_recv, "ESP32 Receive", loss_esp_recv, total_router_send)

# ========================
# COLLECT THROUGHPUT DATA (LOGIC CLEAN – ESP PCAP HAS BOTH DIRECTIONS)
# ========================
esp_send_throughput = []    # ESP -> Server (from ESP pcap)
esp_recv_throughput = []    # Server -> ESP (from ESP pcap)
router_send_throughput = [] # ESP -> Server (from Router pcap)
router_recv_throughput = [] # Server -> ESP (from Router pcap)

# --- ESP PCAP: both directions ---
for pkt in esp_pkts:
    if IP in pkt:
        ts = float(pkt.time)
        payload_len = len(pkt[Raw]) if Raw in pkt else 0

        src = pkt[IP].src
        dst = pkt[IP].dst

        # ESP -> Server
        if src == ESP_IP and dst in SERVER_IPS:
            esp_send_throughput.append((ts, payload_len))

        # Server -> ESP
        elif src in SERVER_IPS and dst == ESP_IP:
            esp_recv_throughput.append((ts, payload_len))


# --- Router PCAP: both directions ---
for pkt in router_pkts:
    if IP in pkt:
        ts = float(pkt.time)
        payload_len = len(pkt[Raw]) if Raw in pkt else 0

        src = pkt[IP].src
        dst = pkt[IP].dst

        # ESP -> Server (egress WAN)
        if src == ESP_IP and dst in SERVER_IPS:
            router_send_throughput.append((ts, payload_len))

        # Server -> ESP (ingress WAN)
        elif src in SERVER_IPS and dst == ESP_IP:
            router_recv_throughput.append((ts, payload_len))



# ========================
# TIME BASE
# ========================
all_ts = [ts for ts, _ in esp_send_throughput + esp_recv_throughput + router_send_throughput + router_recv_throughput] \
         + timestamps_esp_send + timestamps_esp_recv

min_ts = min(all_ts) if all_ts else 0
start_time_str = datetime.fromtimestamp(min_ts).strftime("%H:%M:%S") if min_ts else "00:00:00"

# ========================
# HIGH-RES THROUGHPUT BINNING
# ========================

def group_by_sec(data):
    from collections import defaultdict
    d = defaultdict(int)
    for ts, size in data:
        bin_idx = int((ts - min_ts) / THROUGHPUT_BIN)
        d[bin_idx] += size
    # convert bin index back to time (seconds)
    return sorted((k * THROUGHPUT_BIN, v) for k, v in d.items())
# ========================
# HELPER: moving average / mean line
# ========================
def smooth_curve(x, y, n_estimators=100):
    x = np.array(x).reshape(-1, 1)
    y = np.array(y)
    if len(y) < 3:
        return x.flatten(), y
    # Train a Random Forest Regressor
    rf = RandomForestRegressor(n_estimators=n_estimators, random_state=42)
    rf.fit(x, y)
    y_smooth = rf.predict(x)
    return x.flatten(), y_smooth

esp_send_sec = group_by_sec(esp_send_throughput)
esp_recv_sec = group_by_sec(esp_recv_throughput)
router_send_sec = group_by_sec(router_send_throughput)
router_recv_sec = group_by_sec(router_recv_throughput)
def break_zeros(x, y):
    y2 = []
    for v in y:
        if v == 0:
            y2.append(np.nan)
        else:
            y2.append(v)
    return x, y2

# ========================
# PLOT – 2x3 LAYOUT (GIỮ NGUYÊN)
# ========================
print("[*] Plotting...")
fig, axs = plt.subplots(2, 3, figsize=(20, 10))

# Row 0
axs[0, 0].hist(delays_esp_send, bins=50, color='blue', alpha=0.7)
axs[0, 0].set_title("Delay Histogram (ESP32 Send)")
axs[0, 0].set_xlabel("Delay (ms)")
axs[0, 0].set_ylabel("Packet count")
axs[0, 0].grid(True)

axs[0, 1].plot([t - min_ts for t in timestamps_esp_send], delays_esp_send, '.', label='ESP32 Send', color='blue')
axs[0, 1].plot([t - min_ts for t in timestamps_esp_recv], delays_esp_recv, '.', label='ESP32 Receive', color='red')
axs[0, 1].set_title("Delay over Time")
axs[0, 1].set_xlabel(f"Time from {start_time_str} (s)")
axs[0, 1].set_ylabel("Delay (ms)")
axs[0, 1].legend()
axs[0, 1].grid(True)

if esp_send_sec:
    secs, bytes_send = zip(*esp_send_sec)
    #secs, bytes_send = break_zeros(secs, bytes_send)
    axs[0, 2].plot(secs, bytes_send, label='ESP32 Send', color='blue')
    if len(bytes_send) >= 4:
        x_smooth, y_smooth = smooth_curve(secs, bytes_send)
        axs[0, 2].plot(x_smooth, y_smooth, color='green', linewidth=2, label='Smooth (ESP Send)')
if router_send_sec:
    secs, bytes_send = zip(*router_send_sec)
    #secs, bytes_send = break_zeros(secs, bytes_send)
    axs[0, 2].plot(secs, bytes_send, label='Router Send', color='red')
axs[0, 2].set_title("Throughput Send")
axs[0, 2].set_xlabel(f"Time from {start_time_str} (s)")
axs[0, 2].set_ylabel("Bytes/s")
axs[0, 2].legend()
axs[0, 2].grid(True)

# Row 1
axs[1, 0].hist(delays_esp_recv, bins=50, color='red', alpha=0.7)
axs[1, 0].set_title("Delay Histogram (ESP32 Receive)")
axs[1, 0].set_xlabel("Delay (ms)")
axs[1, 0].set_ylabel("Packet count")
axs[1, 0].grid(True)

if len(delays_esp_send) > 1:
    sorted_indices = np.argsort(timestamps_esp_send)
    sorted_ts = np.array(timestamps_esp_send)[sorted_indices]
    sorted_delays = np.array(delays_esp_send)[sorted_indices]
    jitter_ts = np.diff(sorted_delays)
    axs[1, 1].plot(sorted_ts[1:] - min_ts, jitter_ts, '.', label='ESP32 Send Jitter', color='blue')

if len(delays_esp_recv) > 1:
    sorted_indices = np.argsort(timestamps_esp_recv)
    sorted_ts = np.array(timestamps_esp_recv)[sorted_indices]
    sorted_delays = np.array(delays_esp_recv)[sorted_indices]
    jitter_ts = np.diff(sorted_delays)
    axs[1, 1].plot(sorted_ts[1:] - min_ts, jitter_ts, '.', label='ESP32 Receive Jitter', color='red')

axs[1, 1].set_title("Jitter over Time")
axs[1, 1].set_xlabel(f"Time from {start_time_str} (s)")
axs[1, 1].set_ylabel("Jitter (ms)")
axs[1, 1].legend()
axs[1, 1].grid(True)

if esp_recv_sec:
    secs, bytes_recv = zip(*esp_recv_sec)
    axs[1, 2].plot(secs, bytes_recv, label='ESP32 Receive', color='blue', linestyle='--')
    if len(bytes_recv) >= 4:
        x_smooth, y_smooth = smooth_curve(secs, bytes_recv)
        axs[1, 2].plot(x_smooth, y_smooth, color='green', linewidth=2, linestyle='--', label='Smooth (ESP Recv)')
if router_recv_sec:
    secs, bytes_recv = zip(*router_recv_sec)
    axs[1, 2].plot(secs, bytes_recv, label='Router Receive', color='red', linestyle='--')
axs[1, 2].set_title("Throughput Receive")
axs[1, 2].set_xlabel(f"Time from {start_time_str} (s)")
axs[1, 2].set_ylabel("Bytes/s")
axs[1, 2].legend()
axs[1, 2].grid(True)

plt.tight_layout()
plt.show()
