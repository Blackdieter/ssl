from scapy.all import *
import binascii

input_file = "demo_esp_hexraw.log"
output_pcap = "demo\\demo_esp.pcap"

packets = []

with open(input_file, "r") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue

        # Tách timestamp nanosecond
        if line.startswith("["):
            ts_part, data_part = line.split("]", 1)
            ts_ns = int(ts_part.strip("[]"))
            hex_line = data_part.strip()
        else:
            continue

        # Tìm IP header (45 = IPv4, IHL=5)
        idx = hex_line.find("45")
        if idx == -1:
            print("Không tìm thấy IP header, bỏ dòng:", hex_line)
            continue

        hex_ip = hex_line[idx:]

        try:
            raw_bytes = binascii.unhexlify(hex_ip)
        except Exception as e:
            print("Hex convert lỗi:", e, "line:", hex_line)
            continue

        # Giả lập Ethernet
        eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02", type=0x0800)
        pkt = eth / raw_bytes

        # GÁN TIMESTAMP CHUẨN (Scapy dùng đơn vị giây dạng float)
        pkt.time = ts_ns / 1e9

        packets.append(pkt)

wrpcap(output_pcap, packets)
print(f"Đã ghi {len(packets)} gói ra {output_pcap}")
