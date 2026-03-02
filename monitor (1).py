#!/usr/bin/env python3

# ==========================================================
# Network Yard Monitoring Tool v3.2
# Advanced Analytical Edition
# ==========================================================

import argparse
import ipaddress
import subprocess
import platform
import csv
import datetime
import sqlite3
import logging
import statistics
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

logging.basicConfig(
    filename="network_monitor.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def print_banner(cidr="N/A", threads="N/A", timeout="N/A"):
    system = platform.system()
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    banner = f"""
╔══════════════════════════════════════════════════════════╗
║      Network Yard Monitoring Tool v3.2                  ║
╠══════════════════════════════════════════════════════════╣
 Execution Time  : {now}
 Operating System: {system}
 Target CIDR     : {cidr}
 Threads         : {threads}
 Timeout (ms)    : {timeout}
╚══════════════════════════════════════════════════════════╝
"""
    print(banner)

def init_database():
    conn = sqlite3.connect("network_history.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            ip TEXT,
            status TEXT,
            ttl INTEGER,
            latency REAL,
            timestamp TEXT
        )
    """)
    conn.commit()
    conn.close()

def ping_host(ip, timeout):
    system = platform.system().lower()

    if system == "windows":
        command = ["ping", "-n", "4", "-w", str(timeout), str(ip)]
    else:
        command = ["ping", "-c", "4", "-W", str(int(timeout)/1000), str(ip)]

    try:
        output = subprocess.check_output(
            command,
            stderr=subprocess.STDOUT,
            universal_newlines=True
        )
        return parse_ping(output)
    except subprocess.CalledProcessError:
        return {"status": "DOWN", "ttl": None, "latencies": []}

def parse_ping(output):
    latencies = []
    ttl = None

    for line in output.split("\n"):
        if "TTL=" in line or "ttl=" in line:
            ttl = int(line.split("TTL=")[-1].split()[0])                 if "TTL=" in line else int(line.split("ttl=")[-1].split()[0])

        if "time=" in line:
            latency = float(
                line.split("time=")[-1]
                .split()[0]
                .replace("ms", "")
            )
            latencies.append(latency)

    status = "UP" if latencies else "DOWN"

    return {
        "status": status,
        "ttl": ttl,
        "latencies": latencies
    }

def analyze_metrics(latencies):
    if not latencies:
        return None, None, None, None

    avg = statistics.mean(latencies)
    jitter = max(latencies) - min(latencies)
    p95 = statistics.quantiles(latencies, n=100)[94]         if len(latencies) >= 2 else avg
    packet_loss = (4 - len(latencies)) / 4 * 100

    return avg, jitter, p95, packet_loss

def health_score(results):
    total = len(results)
    up = sum(1 for r in results if r["status"] == "UP")
    availability = (up / total) * 100 if total else 0

    losses = [
        r["packet_loss"]
        for r in results
        if r["packet_loss"] is not None
    ]

    avg_loss = statistics.mean(losses) if losses else 0
    score = (availability * 0.7) + ((100 - avg_loss) * 0.3)

    return round(score, 2)

def scan_network(cidr, timeout, threads):
    network = ipaddress.ip_network(cidr, strict=False)
    results = []

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(ping_host, ip, timeout): ip
            for ip in network.hosts()
        }

        for future in as_completed(futures):
            ip = futures[future]
            data = future.result()

            avg, jitter, p95, packet_loss = analyze_metrics(
                data["latencies"]
            )

            entry = {
                "ip": str(ip),
                "status": data["status"],
                "ttl": data["ttl"],
                "avg_latency": avg,
                "jitter": jitter,
                "p95_latency": p95,
                "packet_loss": packet_loss,
                "timestamp": datetime.datetime.now().isoformat()
            }

            results.append(entry)

    return results

def export_csv(results, filename):
    if not results:
        print("Nenhum resultado para exportar.")
        return

    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=results[0].keys()
        )
        writer.writeheader()
        writer.writerows(results)

def executive_summary(results):
    score = health_score(results)
    total = len(results)
    down = sum(1 for r in results if r["status"] == "DOWN")

    print("\n=========== EXECUTIVE SUMMARY ===========")
    print(f"Total Hosts: {total}")
    print(f"Hosts DOWN: {down}")
    print(f"Network Health Score: {score}/100")
    print("=========================================\n")

def main():

    parser = argparse.ArgumentParser(
        description="Network Yard Monitoring Tool v3.2",
        formatter_class=argparse.RawTextHelpFormatter
    )

    parser.add_argument("cidr", nargs="?", help="Range CIDR (ex: 192.168.1.0/24)")
    parser.add_argument("--threads", type=int, default=30)
    parser.add_argument("--timeout", type=int, default=1000)
    parser.add_argument("--output", default="report_v3.csv")

    print_banner()

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit(1)

    args = parser.parse_args()

    if not args.cidr:
        print("\n[ERRO] Você precisa informar um CIDR válido.\n")
        parser.print_help()
        sys.exit(1)

    print_banner(args.cidr, args.threads, args.timeout)

    init_database()

    results = scan_network(args.cidr, args.timeout, args.threads)

    export_csv(results, args.output)

    executive_summary(results)

    logging.info("Scan finalizado com sucesso")

if __name__ == "__main__":
    main()
