from collections import defaultdict
from scapy.all import sniff

SUSPICIOUS_PORTS = {4444, 1337, 31337, 6666}
icmp_counts = defaultdict(int)

def detect(packet):
    if not packet.haslayer("IP"):
        return

    src = packet["IP"].src
    dst = packet["IP"].dst

    # 1. Частота ICMP (ознака можливого флуду/DoS)
    if packet.haslayer("ICMP") and packet["ICMP"].type == 8:
        icmp_counts[src] += 1
        if icmp_counts[src] >= 10:
            print(f"[ALERT][ICMP] Висока частота echo-request від {src} ({icmp_counts[src]})")

    # 2. Нетипові порти TCP/UDP
    for layer in ("TCP", "UDP"):
        if packet.haslayer(layer):
            sport = packet[layer].sport
            dport = packet[layer].dport
            if sport in SUSPICIOUS_PORTS or dport in SUSPICIOUS_PORTS:
                print(f"[ALERT][PORT] {layer} {src}:{sport} -> {dst}:{dport}")

    # 3. Аномальні DNS-запити (можливий DNS tunneling)
    if packet.haslayer("DNS") and packet["DNS"].qr == 0 and packet["DNS"].qd:
        qname = packet["DNS"].qd.qname.decode(errors="ignore").rstrip(".")
        labels = qname.split(".")
        if len(qname) > 50 or len(labels) >= 5:
            print(f"[ALERT][DNS] Підозрілий домен від {src}: {qname}")

print("Моніторинг активний (Ctrl+C для зупинки)...")
sniff(prn=detect, store=False)