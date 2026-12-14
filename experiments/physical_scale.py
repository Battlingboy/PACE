"""Linux CPU topology, affinity and file residency probes."""
import ctypes
import math
import os
from pathlib import Path

def topology(requested):
    allowed = sorted(os.sched_getaffinity(0))
    entries = {}
    for cpu in allowed:
        base = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology")
        entries[cpu] = dict(socket=int((base / "physical_package_id").read_text()),
                            core=int((base / "core_id").read_text()),
                            siblings=(base / "thread_siblings_list").read_text().strip())
    if requested:
        chosen = [int(n) for n in requested.split(",")]
    else:
        chosen = []
        preferred = ([4] if 4 in entries else []) + allowed
        for anchor in preferred:
            same = [anchor] + [c for c in allowed if c != anchor and entries[c]["socket"] == entries[anchor]["socket"]]
            cores = {}
            for c in same:
                cores.setdefault(entries[c]["core"], c)
            if len(cores) >= 4:
                chosen = list(cores.values())[:4]
                break
    if len(chosen) != 4 or not set(chosen) <= set(allowed):
        raise ValueError(f"Need four allowed logical CPU IDs, available: {allowed}")
    if len({entries[c]["socket"] for c in chosen}) != 1 or len({entries[c]["core"] for c in chosen}) != 4:
        raise ValueError("Select one hardware thread from each of four different cores on the same socket")
    return chosen, {c: entries[c] for c in chosen}


def residency(path):
    """Count resident pages without touching them. The file owner can inspect mincore on Linux."""
    lib = ctypes.CDLL(None, use_errno=True)
    lib.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int,
                        ctypes.c_int, ctypes.c_long]
    lib.mmap.restype = ctypes.c_void_p
    lib.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_ubyte)]
    lib.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    size = path.stat().st_size
    pages = math.ceil(size / os.sysconf("SC_PAGE_SIZE"))
    vec = (ctypes.c_ubyte * pages)()
    with path.open("rb") as file:
        addr = lib.mmap(None, size, 0, 2, file.fileno(), 0)  # PROT_NONE, MAP_PRIVATE
        if addr == ctypes.c_void_p(-1).value:
            raise OSError(ctypes.get_errno(), "mmap for mincore")
        try:
            if lib.mincore(addr, size, vec) != 0:
                raise OSError(ctypes.get_errno(), "mincore")
        finally:
            lib.munmap(addr, size)
    return {"resident": sum(int(x) & 1 for x in vec), "pages": pages}


def advise(path):
    before = residency(path)
    with path.open("rb") as file:
        os.posix_fadvise(file.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
    return {"before_advice": before, "after_advice": residency(path)}


def thread_masks(cpus, constrain=False):
    masks = []
    repaired = 0
    for item in Path("/proc/self/task").iterdir():
        try:
            tid = int(item.name)
            mask = os.sched_getaffinity(tid)
            if constrain and not mask <= set(cpus):
                os.sched_setaffinity(tid, cpus)
                mask = os.sched_getaffinity(tid)
                repaired += 1
            masks.append(tuple(sorted(mask)))
        except ProcessLookupError:
            pass
    unique = sorted(set(masks))
    if not unique or any(not set(mask) <= set(cpus) for mask in unique):
        raise RuntimeError(f"Thread outside permitted CPU set {cpus}: {unique}")
    return {"allowed_masks": unique, "process_threads": len(masks), "rebound_threads": repaired}
