"""Host description for the computer route."""

from __future__ import annotations

import getpass
import os
import platform
import shutil
import socket
import sys
import time
from typing import Any

import psutil

from .audit import mark_started
from .hardware import mounted_volumes, readable_mounts
from .policy import ComputerPolicy


def system_info(policy: ComputerPolicy) -> dict[str, Any]:
    mark_started()
    memory = psutil.virtual_memory()
    # Every mounted volume, not just those holding a readable root: seeing that a drive exists
    # is not reading it. ``readable`` says whether the file tools may read anything on it.
    volumes = mounted_volumes()
    readable = readable_mounts(policy, [v["mount"] for v in volumes])
    disks = [
        {
            "root": v["mount"],
            "device": v["device"],
            "filesystem": v["filesystem"],
            "total_bytes": v["size_bytes"],
            "free_bytes": v["free_bytes"],
            "readable": v["mount"] in readable,
        }
        for v in volumes
    ]
    for root in policy.all_roots():  # a root on a volume psutil did not list (a network share, say)
        if any(str(root) in roots for roots in readable.values()):
            continue
        try:
            usage = shutil.disk_usage(root)
        except OSError:
            continue
        disks.append({"root": str(root), "total_bytes": usage.total, "free_bytes": usage.free, "readable": True})
    try:
        user = getpass.getuser()
    except Exception:  # getuser raises varied errors when no login name is available
        user = None
    return {
        "hostname": socket.gethostname(),
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "machine": platform.machine(),
        "python": sys.version.split()[0],
        "user": user,
        "cpu_count": os.cpu_count(),
        "memory_total_bytes": memory.total,
        "memory_available_bytes": memory.available,
        "uptime_seconds": round(time.time() - psutil.boot_time()),
        "disks": disks,
        "policy": policy.summary(),
    }
