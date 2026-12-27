from scapy.all import sniff

sniff(filter="icmp", prn=lambda x: print(x.summary()), count=10, store=False)