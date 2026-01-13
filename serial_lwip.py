import serial
import binascii
import time

ser = serial.Serial("COM3", 115200, timeout=0)

buffer = bytearray()

def read_frame():
    global buffer

    while True:
        # đọc thêm data nếu có
        n = ser.in_waiting
        if n:
            buffer += ser.read(n)

        # tìm header aa55
        idx = buffer.find(b'\xaa\x55')
        if idx == -1:
            # chưa có header, bỏ bớt rác
            if len(buffer) > 1024:
                buffer = buffer[-1024:]
            return None

        # chưa đủ header + dir + len
        if len(buffer) < idx + 5:
            return None

        # parse length (little endian)
        dir_flag = buffer[idx + 2]
        length = buffer[idx + 3] | (buffer[idx + 4] << 8)

        frame_len = 2 + 1 + 2 + length  # aa55 + dir + len + data

        # chưa đủ full frame
        if len(buffer) < idx + frame_len:
            return None

        # cắt frame ra
        frame = buffer[idx: idx + frame_len]

        # remove frame khỏi buffer
        buffer = buffer[idx + frame_len:]

        return frame
with open("ip_hex_4.log", "a", encoding="utf-8") as f:
    while True:
        frame = read_frame()
        if frame:
            ts = time.strftime("%H:%M:%S")
            hex_str = binascii.hexlify(frame).decode("ascii")
            line = f"[{ts}] {hex_str}"
            print(line)
            f.write(line + "\n")
            f.flush()
