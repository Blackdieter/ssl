import pandas as pd
import matplotlib.pyplot as plt

def load_and_process(csv_file, qos_level):
    print(f"\n=== Loading {csv_file} (QoS{qos_level}) ===")

    df = pd.read_csv(csv_file)

    # ======================================================
    # 1) Compute MEAN per sequence including duplicates
    # ======================================================
    df_mean = df.groupby("seq", as_index=False).agg({
        "latency_ms": "mean",
        "recv_ts_epoch_ms": "mean",
        "payload_size": "mean",
        "rssi": "mean"
    })

    df_mean = df_mean.sort_values("seq").reset_index(drop=True)

    # ======================================================
    # 2) Compute inter-arrival + jitter based on mean timestamp
    # ======================================================
    df_mean["inter_arrival"] = df_mean["recv_ts_epoch_ms"].diff()
    df_mean["jitter"] = df_mean["inter_arrival"].diff()

    # ======================================================
    # 3) Throughput (per-second) using mean timestamps
    # ======================================================
    df_mean["sec"] = (df_mean["recv_ts_epoch_ms"] - df_mean["recv_ts_epoch_ms"].min()) // 1000
    throughput = df_mean.groupby("sec")["payload_size"].sum()

    # Overall throughput
    total_bytes = df_mean["payload_size"].sum()
    total_time_s = (df_mean["recv_ts_epoch_ms"].max() - df_mean["recv_ts_epoch_ms"].min()) / 1000
    overall_tput = total_bytes / total_time_s if total_time_s > 0 else 0

    print(f"Overall throughput: {overall_tput:.2f} bytes/s")
    print(f"Mean latency: {df_mean['latency_ms'].mean():.4f} ms")
    print(f"Mean jitter: {df_mean['jitter'].mean():.4f} ms")

    # ======================================================
    # 4) Packet loss / duplicate map (raw df)
    # ======================================================
    seq_min = df["seq"].min()
    seq_max = df["seq"].max()

    counts = df.groupby("seq").size()
    packet_map = pd.Series(index=range(seq_min, seq_max + 1), dtype=int).fillna(0)

    for seq, cnt in counts.items():
        packet_map.loc[seq] = cnt

    return df_mean, throughput, packet_map


# ==============================
# Load all QoS
# ==============================
datasets = {
    "QoS0": ("log_qos0.csv", 0),
    "QoS1": ("log_qos1.csv", 1),
    "QoS2": ("log_qos2.csv", 2),
}

results = {}

for qos, (file, level) in datasets.items():
    df_mean, tp, pmap = load_and_process(file, level)

    missing_seq = pmap[pmap == 0].index.tolist()
    duplicate_seq = pmap[pmap > 1].index.tolist()

    print(f"\n=== {qos} Packet Check ===")
    print(f"Missing packets ({len(missing_seq)}): {missing_seq}")
    print(f"Duplicate packets ({len(duplicate_seq)}): {duplicate_seq}")

    results[qos] = (df_mean, tp, pmap)


# ==============================
# Plot
# ==============================
plt.style.use("seaborn-v0_8-whitegrid")
fig, axs = plt.subplots(4, 1, figsize=(10, 7))

# Latency
for qos, (df, _, _) in results.items():
    axs[0].plot(df["seq"], df["latency_ms"], label=qos)
axs[0].set_title("Mean Latency per Sequence")
axs[0].set_ylabel("Latency (ms)")
axs[0].legend()

# Jitter
for qos, (df, _, _) in results.items():
    axs[1].plot(df["seq"], df["jitter"], label=qos)
axs[1].set_title("Mean Jitter per Sequence")
axs[1].set_ylabel("Jitter (ms)")
axs[1].legend()

# RSSI
for qos, (df, _, _) in results.items():
    axs[2].plot(df["seq"], df["rssi"], label=qos)
axs[2].set_title("Mean RSSI per Sequence")
axs[2].set_ylabel("RSSI (dBm)")
axs[2].legend()

# Packet loss / duplicate
for qos, (_, _, pmap) in results.items():
    axs[3].plot(pmap.index, pmap.values, label=qos)
axs[3].set_title("Packet Loss & Duplicate Map")
axs[3].set_ylabel("Count (0=missing, >1=dup)")
axs[3].set_xlabel("Sequence")
axs[3].legend()

plt.tight_layout()
plt.show()
