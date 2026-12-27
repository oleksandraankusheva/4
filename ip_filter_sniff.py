import argparse
import datetime
from scapy.all import sniff

def build_bpf_filter(ip: str | None, mode: str) -> str:
    if not ip:
        return ""
    if mode == "src":
        return f"ip src host {ip}"
    if mode == "dst":
        return f"ip dst host {ip}"
    return f"host {ip}"

def make_callback(target_ip: str | None, mode: str, log_path: str | None):
    log_file = open(log_path, "a", encoding="utf-8") if log_path else None

    def handle_packet(packet):
        if not packet.haslayer("IP"):
            return
        src = packet["IP"].src
        dst = packet["IP"].dst
        proto = packet["IP"].proto

        if target_ip:
            if mode == "src" and src != target_ip:
                return
            if mode == "dst" and dst != target_ip:
                return
            if mode == "both" and target_ip not in (src, dst):
                return

        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"{ts} proto={proto} {src} -> {dst}"
        print(f"[IP-FILTER] {line}")

        if log_file:
            log_file.write(line + "\n")
            log_file.flush()

    return handle_packet, log_file

def main():
    parser = argparse.ArgumentParser(description="Варіант 1: Фільтр трафіку з певного IP")
    parser.add_argument("--ip", required=True, help="Цільова IPv4-адреса, наприклад 192.168.2.105")
    parser.add_argument("--mode", choices=["src", "dst", "both"], default="src", help="Напрямок фільтрації")
    parser.add_argument("--count", type=int, default=50, help="Кількість пакетів (0 = без обмеження)")
    parser.add_argument("--log", default="ip_filter_log.txt", help="Файл для збереження логу")
    args = parser.parse_args()

    bpf = build_bpf_filter(args.ip, args.mode)
    callback, log_file = make_callback(args.ip, args.mode, args.log)

    print(f"Фільтр IP={args.ip} (mode={args.mode}), BPF='{bpf}'...")
    try:
        sniff(
            filter=bpf or None,
            prn=callback,
            count=args.count if args.count > 0 else 0,
            store=False,
        )
    finally:
        if log_file:
            log_file.close()

if __name__ == "__main__":
    main()