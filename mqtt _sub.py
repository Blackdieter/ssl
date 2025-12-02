import paho.mqtt.client as mqtt
import re
import time
import csv

BROKER   = "4c8dbb6a8aee4f00817bec69a4103bd9.s1.eu.hivemq.cloud"
PORT     = 8883
TOPIC    = "/topic/ntp_time"
USERNAME = "admin"          # replace with your HiveMQ Cloud username
PASSWORD = "Toilaadmin1"    # replace with your HiveMQ Cloud password
CA_CERT = r"D:/4_ARCHIEVE/ssl/main/mqtt_eclipseprojects_io.pem"

CSV_FILE = "subscriber_log.csv"

# Regex to extract fields like seq=123,ts=1731484800000,qos=0
pattern = re.compile(r"seq=(\d+),ts=(\d+),qos=(\d+)")

# Prepare CSV file with header
CSV_FILE = "subscriber_log.csv"

# Prepare CSV file with header
with open(CSV_FILE, "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow([
        "seq", "pub_ts_epoch_ms", "local_send_ts",
        "qos", "packet_id", "payload_size",
        "checksum_ok",   # only 0 or 1
        "rssi", "recv_ts_epoch_ms", "latency_ms"
    ])

def on_connect(client, userdata, flags, rc):
    print("Connected with result code", rc)
    client.subscribe(TOPIC, qos=0)

def on_message(client, userdata, msg):
    payload = msg.payload.decode(errors="ignore").rstrip('X')
    print("Raw payload:", payload)

    try:
        fields = payload.split(",")
        if len(fields) >= 8:
            seq = int(fields[0])
            pub_ts_epoch_ms = int(fields[1])
            local_send_ts = float(fields[2])
            qos = int(fields[3])
            packet_id = int(fields[4])
            payload_size = int(fields[5])
            checksum_sent = int(fields[6])
            rssi = int(fields[7])

            # Recompute checksum from the part before checksum field
            raw_for_checksum = ",".join(fields[0:6]) + ","
            checksum_calc = sum(raw_for_checksum.encode())
            checksum_ok = 1 if checksum_calc == checksum_sent else 0

            recv_ts_epoch_ms = int(time.time() * 1000)
            latency_ms = recv_ts_epoch_ms - pub_ts_epoch_ms

            print(f"Decoded: seq={seq}, pub_ts={pub_ts_epoch_ms}, recv_ts={recv_ts_epoch_ms}, "
                  f"latency={latency_ms}ms, qos={qos}, size={payload_size}, checksum_ok={checksum_ok}, rssi={rssi}")

            # Append to CSV
            with open(CSV_FILE, "a", newline="") as f:
                writer = csv.writer(f)
                writer.writerow([seq, pub_ts_epoch_ms, local_send_ts,
                                 qos, packet_id, payload_size,
                                 checksum_ok,
                                 rssi, recv_ts_epoch_ms, latency_ms])
        else:
            print("Payload did not have enough fields")
    except Exception as e:
        print("Error parsing payload:", e)
def main():
    client = mqtt.Client(client_id="python-subscriber")
    client.username_pw_set(USERNAME, PASSWORD)
    client.tls_set(ca_certs=CA_CERT)
    client.on_connect = on_connect
    client.on_message = on_message

    client.connect(BROKER, PORT, keepalive=60)
    client.loop_forever()

if __name__ == "__main__":
    main()
