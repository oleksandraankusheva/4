from scapy.all import sniff

def dns_filter(packet):
    if packet.haslayer("DNS") and packet.haslayer("IP") and packet["DNS"].qd:
        qname = packet["DNS"].qd.qname.decode(errors="ignore")
        print(f"[DNS] {packet['IP'].src} запитує {qname}")

sniff(filter="udp port 53", prn=dns_filter, count=20, store=False)
