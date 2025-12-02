import pandas as pd
import matplotlib.pyplot as plt

# =============================
# Load CSV
# =============================
df = pd.read_csv("subscriber_log_qos1.csv")
df = pd.read_csv("subscriber_log.csv")


# =============================
# Metrics Calculation
# =============================

# Inter-arrival time (ms)
df["inter_arrival"] = df["recv_ts_epoch_ms"].diff()

# Jitter = variation of inter-arrival
df["jitter"] = df["inter_arrival"].diff()

# Throughput (bytes per second)
df["sec"] = (df["recv_ts_epoch_ms"] - df["recv_ts_epoch_ms"].min()) // 1000
throughput = df.groupby("sec")["payload_size"].sum()

# Packet loss
expected = df["seq"].iloc[-1] - df["seq"].iloc[0] + 1
received = len(df)
packet_loss_rate = 1 - (received / expected)

print("=== MQTT Metrics ===")
print(f"Total packets received: {received}")
print(f"Expected packets: {expected}")
print(f"Packet loss rate: {packet_loss_rate * 100:.2f}%\n")

# =============================
# Styling
# =============================
plt.style.use("seaborn-v0_8-whitegrid")  # clean, modern
title_font = {"fontsize": 14, "fontweight": "bold"}
label_font = {"fontsize": 12}

# =============================
# Visualization (4 subplots)
# =============================
fig, axs = plt.subplots(4, 1, figsize=(12, 15), sharex=False)

# ---- Latency subplot ----
axs[0].plot(df["seq"], df["latency_ms"])
axs[0].set_title("Latency over Packets", **title_font)
axs[0].set_ylabel("Latency (ms)", **label_font)

# ---- Jitter subplot ----
axs[1].plot(df["seq"], df["jitter"])
axs[1].set_title("Jitter over Packets", **title_font)
axs[1].set_ylabel("Jitter (ms)", **label_font)

# ---- Throughput subplot ----
axs[2].plot(throughput.index, throughput.values)
axs[2].set_title("Throughput", **title_font)
axs[2].set_ylabel("Bytes/s", **label_font)

# ---- RSSI subplot ----
axs[3].plot(df["seq"], df["rssi"])
axs[3].set_title("RSSI over Packets", **title_font)
axs[3].set_ylabel("RSSI (dBm)", **label_font)
axs[3].set_xlabel("Sequence Number", **label_font)

# =============================
# Final formatting
# =============================
plt.tight_layout(pad=2.0)
plt.show()
