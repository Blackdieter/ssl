import serial
import binascii
import time

# ================= SERIAL CONFIG =================
ser = serial.Serial("COM3", 115200, timeout=0)

# ================= RAW IP BUFFER =================
buffer = bytearray()

# ================= AA55 FRAME READER (GIỮ NGUYÊN) =================
def read_frame():
    global buffer

    n = ser.in_waiting
    if n:
        buffer += ser.read(n)

    idx = buffer.find(b'\xaa\x55')
    if idx == -1:
        if len(buffer) > 1024:
            buffer = buffer[-1024:]
        return None

    if len(buffer) < idx + 5:
        return None

    length = buffer[idx + 3] | (buffer[idx + 4] << 8)
    frame_len = 2 + 1 + 2 + length

    if len(buffer) < idx + frame_len:
        return None

    frame = buffer[idx: idx + frame_len]
    buffer = buffer[idx + frame_len:]
    return frame

# ================= MQTT ASCII LINE READER =================
def read_ascii_line():
    try:
        line = ser.readline()
        if not line:
            return None
        return line.decode("utf-8", errors="ignore").strip()
    except Exception:
        return None

# ================= MAIN LOOP =================
with open("demo_esp_hexraw.log", "a", encoding="utf-8") as ip_log:
    while True:
        # --------  Bắt frame IP (binary) --------
        frame = read_frame()
        if frame:
            ts_ns = time.time_ns()
            hex_str = binascii.hexlify(frame).decode("ascii")
            line = f"[{ts_ns}] {hex_str}"

            print(line)
            ip_log.write(line + "\n")
            ip_log.flush()
            continue

