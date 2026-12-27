import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

TASKS = [
    {"name": "analysis.py", "args": [], "timeout": None},
    {"name": "dns_sniff.py", "args": [], "timeout": 15},
    {"name": "icmp_sniff.py", "args": [], "timeout": 15},
    {"name": "log_sniff.py", "args": [], "timeout": None},
    {"name": "detect_anomalies.py", "args": [], "timeout": 15},
    {
        "name": "ip_filter_sniff.py",
        "args": ["--ip", "192.168.2.105", "--mode", "src", "--count", "30"],
        "timeout": 20,
    },
]


def run_task(task: dict) -> None:
    script_path = BASE_DIR / task["name"]
    if not script_path.exists():
        print(f"[SKIP] Файл не знайдено: {task['name']}")
        return

    cmd = [sys.executable, str(script_path), *task["args"]]
    timeout = task["timeout"]
    print(f"\n=== Запуск {task['name']} ===")
    if task["args"]:
        print(f"Аргументи: {' '.join(task['args'])}")

    try:
        subprocess.run(cmd, cwd=BASE_DIR, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        print(f"[INFO] {task['name']} зупинено за таймаутом ({timeout} с)")
    except KeyboardInterrupt:
        print(f"\n[INFO] Зупинено користувачем під час {task['name']}")
        raise


def main() -> None:
    print(f"Робоча папка: {BASE_DIR}")
    try:
        for task in TASKS:
            run_task(task)
    except KeyboardInterrupt:
        print("\nЗагальний запуск перервано.")
    else:
        print("\nУсі скрипти завершено.")


if __name__ == "__main__":
    main()