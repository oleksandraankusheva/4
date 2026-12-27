from scapy.all import sniff

def packet_callback(packet):
    if packet.haslayer("IP"):
        print(f"[IP] {packet['IP'].src} -> {packet['IP'].dst}")

sniff(prn=packet_callback, count=50, store=False)

