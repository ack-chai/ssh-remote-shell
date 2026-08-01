"""
Lightweight host system-monitoring stats.
stdlib only (no psutil dependency) - reads /proc on Linux, falls back
gracefully elsewhere.
"""
import os
import shutil
import platform
import time

_START_TIME = time.time()


def get_system_stats() -> dict:
    stats = {
        "hostname": platform.node(),
        "platform": platform.platform(),
        "server_uptime_seconds": round(time.time() - _START_TIME, 1),
    }

    try:
        stats["load_avg"] = os.getloadavg()
    except (AttributeError, OSError):
        stats["load_avg"] = None

    try:
        with open("/proc/meminfo") as f:
            meminfo = {}
            for line in f:
                key, _, val = line.partition(":")
                meminfo[key.strip()] = val.strip()
        total_kb = int(meminfo.get("MemTotal", "0 kB").split()[0])
        avail_kb = int(meminfo.get("MemAvailable", "0 kB").split()[0])
        stats["mem_total_mb"] = round(total_kb / 1024, 1)
        stats["mem_available_mb"] = round(avail_kb / 1024, 1)
        stats["mem_used_percent"] = (
            round((1 - avail_kb / total_kb) * 100, 1) if total_kb else None
        )
    except (FileNotFoundError, KeyError, ZeroDivisionError):
        stats["mem_total_mb"] = None
        stats["mem_available_mb"] = None
        stats["mem_used_percent"] = None

    try:
        du = shutil.disk_usage("/")
        stats["disk_total_gb"] = round(du.total / (1024 ** 3), 1)
        stats["disk_used_gb"] = round(du.used / (1024 ** 3), 1)
        stats["disk_used_percent"] = round(du.used / du.total * 100, 1)
    except OSError:
        stats["disk_total_gb"] = None
        stats["disk_used_gb"] = None
        stats["disk_used_percent"] = None

    return stats
