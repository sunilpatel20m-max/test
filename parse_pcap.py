import subprocess

cmd = [
    r"C:\Program Files\Wireshark\tshark.exe",
    "-r", r"C:\Users\SKY\Documents\test1.pcapng",
    "-Y", "tcp.port == 39800 || tcp.port == 39698",
    "-T", "fields",
    "-e", "frame.time_relative",
    "-e", "ip.src",
    "-e", "ip.dst",
    "-e", "tcp.payload"
]

out = subprocess.check_output(cmd).decode('utf-8', errors='ignore')

lines = out.split('\n')
print(f"Total lines: {len(lines)}")
for line in lines:
    line = line.strip()
    if not line: continue
    parts = line.split('\t')
    if len(parts) >= 4:
        ts, src, dst, payload = parts[0], parts[1], parts[2], parts[3]
        if src == '192.168.31.240' and payload:
            if len(payload) > 8:
                print(f'{float(ts):.2f}: {payload[:200]}... len={len(payload)}')
                
