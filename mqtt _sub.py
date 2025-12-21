import paho.mqtt.client as mqtt
import argparse
import re
import time
import csv
import ssl

# ===== Arguments =====
parser = argparse.ArgumentParser()
parser.add_argument("--topic0", default="/topic/qos0", help="QoS 0 topic")
parser.add_argument("--topic1", default="/topic/qos1", help="QoS 1 topic")
parser.add_argument("--topic2", default="/topic/qos2", help="QoS 2 topic")   # NEW
args = parser.parse_args()

#BROKER   = "4c8dbb6a8aee4f00817bec69a4103bd9.s1.eu.hivemq.cloud"
BROKER = "broker.hivemq.com"
PORT     = 1883
USERNAME = "admin"
PASSWORD = "Toilaadmin1"
CA_CERT  = r"D:/4_ARCHIEVE/ssl/main/mqtt_eclipseprojects_io.pem"

CSV_QOS0 = "/log_data/log_qos0_1.csv"
CSV_QOS1 = "/log_data/log_qos1_1.csv"
CSV_QOS2 = "/log_datalog_qos2_1.csv"   # NEW

# ===== Prepare CSV files =====
def prepare_csv(filename):
    with open(filename, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([
            "seq", "pub_ts_epoch_ms", "local_send_ts",
            "qos", "packet_id", "payload_size",
            "checksum_ok",
            "rssi", "recv_ts_epoch_ms", "latency_ms"
        ])

prepare_csv(CSV_QOS0)
prepare_csv(CSV_QOS1)
prepare_csv(CSV_QOS2)   # NEW

# ===== MQTT callbacks =====
def save_to_csv(filename, row):
    with open(filename, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(row)

def on_connect(client, userdata, flags, rc):
    print("Connected:", rc)
    client.subscribe(args.topic0, qos=0)
    client.subscribe(args.topic1, qos=1)
    client.subscribe(args.topic2, qos=2)   # NEW
    print(f"Subscribed: {args.topic0} (q0), {args.topic1} (q1), {args.topic2} (q2)")

def on_message(client, userdata, msg):
    payload = msg.payload.decode(errors="ignore").rstrip('X')
    print(f"\n[{msg.topic}] Raw payload: {payload}")

    fields = payload.split(",")
    try:
        seq              = int(fields[0])
        pub_ts_ms        = int(fields[1])
        local_send_ts    = float(fields[2])
        qos              = int(fields[3])
        packet_id        = int(fields[4])
        payload_size     = int(fields[5])
        checksum_sent    = int(fields[6])
        rssi             = int(fields[7])

        # Recalculate checksum
        raw_for_checksum = ",".join(fields[0:6]) + ","
        checksum_calc    = sum(raw_for_checksum.encode())
        checksum_ok      = 1 if checksum_calc == checksum_sent else 0

        recv_ts_ms = int(time.time() * 1000)
        latency_ms = recv_ts_ms - pub_ts_ms

        row = [
            seq, pub_ts_ms, local_send_ts,
            qos, packet_id, payload_size,
            checksum_ok,
            rssi, recv_ts_ms, latency_ms
        ]

        # ===== Save to CSV based on topic =====
        if msg.topic == args.topic0:
            save_to_csv(CSV_QOS0, row)
        elif msg.topic == args.topic1:
            save_to_csv(CSV_QOS1, row)
        elif msg.topic == args.topic2:     # NEW
            save_to_csv(CSV_QOS2, row)

    except Exception as e:
        print("Error:", e)

# ===== Main =====
def main():
    client = mqtt.Client(client_id="python-subscriber")
    client.username_pw_set(USERNAME, PASSWORD)
    client.tls_set(CA_CERT, tls_version=ssl.PROTOCOL_TLSv1_2)

    client.on_connect = on_connect
    client.on_message = on_message

    client.connect(BROKER, PORT, keepalive=60)
    client.loop_forever()

if __name__ == "__main__":
    main()
