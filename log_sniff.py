import datetime
from scapy.all import sniff

log_path = "traffic_log.txt"

with open(log_path, "a", encoding="utf-8") as f:
    def log_packet(packet):
        if packet.haslayer("IP"):
            ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            proto = packet["IP"].proto
            line = f"{ts} proto={proto} {packet['IP'].src} -> {packet['IP'].dst}\n"
            f.write(line)
            f.flush()

    sniff(prn=log_packet, count=100, store=False)