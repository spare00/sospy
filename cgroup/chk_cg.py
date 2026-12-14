#!/usr/bin/env python3
"""
chk_cg.py - Check for cgroup deviations from defaults inside a sosreport snapshot.

Usage:
  ./chk_cg.py [-v] [-d] [-u UNIT_PATTERN] [--no-color] [--summary]

Options:
  -v                 Verbose output (more details)
  -d                 Debug output (trace IO)
  -u UNIT_PATTERN    Filter by substring. If pattern looks like a specific
                     unit/slice (*.service|*.scope|*.slice), a detailed report
                     for matching entries is printed, incl. *origin of change*.
  --no-color         Disable ANSI coloring (also auto-disables if stdout not TTY
                     or if NO_COLOR is set)
  --summary          Show cgroup and mount counts, including empty v1 session scopes.

Notes:
  - Reads ONLY from the current directory (sosreport root).
  - Supports cgroup v2 and v1 (cpu/memory/pids).
  - Detects deviations by comparing each directory to ITS PARENT.
"""

import argparse
import sys
import os
import re
from collections import Counter
from pathlib import Path
from typing import Optional, Tuple, Dict, Any, List

# ---------------------- Globals ----------------------
VERBOSE = False
DEBUG = False
UNIT_FILTER: Optional[str] = None
USE_COLOR = True
ROOT = Path(".").resolve()
SUBSYSTEM_FILTER: Optional[str] = None

def vprint(*a, **k):
    if VERBOSE:
        print(*a, **k)

def dprint(*a, **k):
    if DEBUG:
        print("[DBG]", *a, **k)

def match_unit(path_str: str) -> bool:
    if UNIT_FILTER is None:
        return True
    return UNIT_FILTER in path_str

def looks_like_specific_unit(s: Optional[str]) -> bool:
    if not s:
        return False
    return s.endswith((".service", ".scope", ".slice"))

# ---------------------- Color helpers ----------------------
def _color(s: str, code: str) -> str:
    if not USE_COLOR:
        return s
    return f"\033[{code}m{s}\033[0m"

def c_green(s: str) -> str:
    return _color(s, "32")  # green

def c_yellow(s: str) -> str:
    return _color(s, "33")  # yellow

def c_red(s: str) -> str:
    return _color(s, "31")  # red

def changed_str(flag: bool) -> str:
    return c_yellow("yes") if flag else c_green("no")

# ---------------------- FS helpers ----------------------
def exists(p: Path) -> bool:
    try:
        return p.exists()
    except Exception:
        return False

def list_dirs(p: Path) -> List[Path]:
    try:
        return [x for x in p.iterdir() if x.is_dir()]
    except Exception as e:
        dprint(f"failed to list {p}: {e}")
        return []

def read_first_line(p: Path) -> Optional[str]:
    try:
        with p.open("r", encoding="utf-8", errors="ignore") as f:
            s = f.readline().strip()
            dprint(f"read {p}: {s!r}")
            return s
    except Exception as e:
        dprint(f"failed to read {p}: {e}")
        return None

# ---------------------- Utilities for pretty output ----------------------
def human_bytes(n_str: Optional[str]) -> str:
    if n_str is None:
        return "unknown"
    if isinstance(n_str, str) and n_str.lower() == "max":
        return "unlimited"
    try:
        n = int(n_str)
    except Exception:
        return str(n_str)
    if n >= (1 << 60):  # treat absurdly large as unlimited in v1
        return "unlimited"
    units = ["B","KiB","MiB","GiB","TiB","PiB","EiB"]
    val = float(n); i = 0
    while val >= 1024 and i < len(units)-1:
        val /= 1024.0; i += 1
    out = f"{val:.2f} {units[i]}"
    return out.replace(".00","")

def cpu_ratio_to_str(r: Optional[float]) -> str:
    if r is None:
        return "unlimited"
    return f"{r:.3f} CPUs"

def yesno(b: bool) -> str:
    return "yes" if b else "no"

# ---------------------- Detect cgroup version ----------------------
def detect_cgv(root: Path) -> str:
    for base in (root / "sys" / "fs" / "cgroup", root / "cgroup"):
        if exists(base / "cgroup.controllers"):
            return "v2"
        if any(exists(base / n) for n in ("cpu", "cpuacct", "memory", "pids")):
            return "v1"
    return "unknown"

# ---------------------- Cgroup summary ----------------------
def snapshot_path(root: Path, source: str) -> Optional[Path]:
    try:
        path = (root / source).resolve()
        path.relative_to(root)
        return path
    except (OSError, RuntimeError, ValueError) as e:
        dprint(f"invalid snapshot path {source}: {e}")
        return None

def read_snapshot_lines(root: Path, source: str) -> List[str]:
    path = snapshot_path(root, source)
    if path is None:
        return []
    try:
        return path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as e:
        dprint(f"failed to read {source}: {e}")
        return []

def report_cgroup_mounts(root: Path) -> Tuple[Counter, List[str]]:
    sources = (
        "proc/self/mountinfo",
        "proc/mounts",
        "proc/self/mounts",
        "proc/1/mountinfo",
        "sos_commands/filesys/mount_-l",
        "mount",
    )
    for source in sources:
        types = Counter()
        v1_paths = []
        for line in read_snapshot_lines(root, source):
            if source.endswith("/mountinfo"):
                before, separator, after = line.partition(" - ")
                left, right = before.split(), after.split()
                if not separator or len(left) < 6 or len(right) < 3:
                    continue
                fstype, target = right[0], left[4] if left[3] == "/" else None
            elif source.startswith("proc/"):
                fields = line.split()
                if len(fields) != 6 or not all(field.isdecimal() for field in fields[4:]):
                    continue
                target, fstype = fields[1:3]
            else:
                match = re.match(r"^\S+ on (.+) type (\S+) \(", line)
                if not match:
                    continue
                target, fstype = match.groups()
            types[fstype] += 1
            if fstype == "cgroup" and target and target.startswith("/"):
                path = re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m[1], 8)), target)
                if path != "/":
                    v1_paths.append(path.lstrip("/"))
        if types:
            v1, v2 = types["cgroup"], types["cgroup2"]
            print(f"Cgroup mounts: {v1 + v2} (v1: {v1}, v2: {v2}; source: {source})")
            return types, v1_paths
    print("Cgroup mounts: unavailable (no usable mount table in snapshot)")
    return Counter(), []

def v1_captured_counts(
    root: Path, mount_paths: List[str]
) -> Tuple[Dict[Path, int], Dict[Path, Tuple[int, int, int]]]:
    sources = list(mount_paths)
    controllers = {
        "blkio", "cpu", "cpuacct", "cpuset", "devices", "freezer", "hugetlb",
        "memory", "net_cls", "net_prio", "perf_event", "pids", "rdma",
    }
    # Mount metadata can name only some of the hierarchies saved in the archive.
    for base in ("sys/fs/cgroup", "cgroup"):
        path = snapshot_path(root, base)
        if path is None or exists(path / "cgroup.controllers") or exists(path / "cgroup.stat"):
            continue
        if exists(path / "tasks"):
            sources.append(base)
            continue
        for child in list_dirs(path):
            if child.name == "unified":
                continue
            source = str(child.relative_to(root))
            hierarchy = snapshot_path(root, source)
            if hierarchy is None:
                continue
            if (
                set(child.name.split(",")).issubset(controllers)
                or child.name == "systemd"
                or exists(hierarchy / "tasks")
            ):
                sources.append(source)

    counts = {}
    session_counts = {}
    for source in sources:
        path = snapshot_path(root, source)
        if path is None or path == root or path in counts:
            continue
        descendants = -1
        sessions = empty = checked = 0
        has_pids = "pids" in path.name.split(",")
        # Exclude the hierarchy root and symlinks to other cgroup directories.
        for directory, _, files in os.walk(path):
            descendants += 1
            if descendants == 0:
                has_pids |= "pids.current" in files
                continue
            name = os.path.basename(directory)
            if not (name.startswith("session-") and name.endswith(".scope")):
                continue
            sessions += 1
            if "pids.current" not in files:
                continue
            has_pids = True
            counter = Path(directory) / "pids.current"
            if counter.is_symlink() or not counter.is_file():
                continue
            try:
                current = int(read_first_line(counter) or "")
            except ValueError:
                continue
            if current >= 0:
                checked += 1
                empty += current == 0
        if descendants >= 0:
            counts[path] = descendants
            if has_pids:
                session_counts[path] = (empty, checked, sessions)
    return counts, session_counts

def report_cgroup_summary(root: Path) -> None:
    print("== chk_cg: cgroup summary (sosreport mode) ==")
    mount_types, v1_paths = report_cgroup_mounts(root)
    captured, session_counts = v1_captured_counts(root, v1_paths)

    stats = {}
    stats_source = None
    for base in ("sys/fs/cgroup", "sys/fs/cgroup/unified", "cgroup", "cgroup/unified"):
        source = f"{base}/cgroup.stat"
        for line in read_snapshot_lines(root, source):
            fields = line.split()
            if len(fields) != 2 or fields[0] not in (
                "nr_descendants", "nr_dying_descendants", "nr_dying_subsys_memory"
            ):
                continue
            try:
                count = int(fields[1])
            except ValueError:
                continue
            if count >= 0:
                stats[fields[0]] = count
        if stats:
            stats_source = source
            break
    hierarchies: Dict[int, Tuple[int, List[str]]] = {}
    for line in read_snapshot_lines(root, "proc/cgroups"):
        fields = line.split()
        if len(fields) != 4 or fields[3] != "1":
            continue
        controller, hierarchy, count, _ = fields
        try:
            hierarchy_id, total = int(hierarchy), int(count)
        except ValueError:
            continue
        if hierarchy_id > 0 and total >= 0:
            _, controllers = hierarchies.setdefault(hierarchy_id, (total, []))
            controllers.append(controller)
    has_v1 = bool(mount_types["cgroup"] or captured or hierarchies)
    if stats or mount_types["cgroup2"] or not has_v1:
        print(f"Cgroup v2 counters ({stats_source or 'no usable cgroup.stat in snapshot'}):")
        print(f"  Live cgroups (descendants): {stats.get('nr_descendants', 'unavailable')}")
        print(f"  Dying cgroups (descendants): {stats.get('nr_dying_descendants', 'unavailable')}")
        if "nr_dying_subsys_memory" in stats:
            print(f"  Dying memory cgroups: {stats['nr_dying_subsys_memory']}")

    if has_v1:
        print("Cgroup v1 live cgroups (counted from captured descendant directories):")
        if captured:
            for path, count in sorted(captured.items()):
                print(f"  {path.relative_to(root)}: {count}")
                if path in session_counts:
                    empty, checked, sessions = session_counts[path]
                    empty_display = empty if checked or not sessions else "unavailable"
                    message = f"Empty session scopes (pids.current = 0): {empty_display}"
                    if empty:
                        message = c_yellow(f"WARNING: {message}")
                    print(f"    {message} ({checked}/{sessions} checked, {sessions - checked} unknown)")
        else:
            print("  unavailable (no hierarchy directories in snapshot)")
        print("  Dying cgroups (descendants): unavailable")
    if hierarchies:
        print("Cgroup v1 totals (proc/cgroups, live and dying combined, including hierarchy roots):")
        for hierarchy_id, (total, controllers) in sorted(hierarchies.items()):
            print(f"  Hierarchy {hierarchy_id} ({', '.join(controllers)}): {total}")

    print("Compare counts from the same sources across snapshots for sustained growth.")

# ---------------------- systemd manager defaults ----------------------
CONF_KEYS = {
    "DefaultCPUAccounting",
    "DefaultMemoryAccounting",
    "DefaultTasksAccounting",
    "DefaultTasksMax",
}

KEY_RE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]+)\s*=\s*(.*?)\s*$")

def parse_systemd_conf(path: Path) -> Dict[str, str]:
    found: Dict[str, str] = {}
    if not exists(path):
        return found
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = KEY_RE.match(line)
            if not m:
                continue
            k, v = m.group(1), m.group(2).strip()
            if k in CONF_KEYS:
                found[k] = v
    except Exception as e:
        dprint(f"parse_systemd_conf({path}): {e}")
    return found

def layered_systemd_defaults() -> Dict[str, Dict[str, Any]]:
    vendor = parse_systemd_conf(ROOT / "usr" / "lib" / "systemd" / "system.conf")
    local = parse_systemd_conf(ROOT / "etc" / "systemd" / "system.conf")
    dropins_dir = ROOT / "etc" / "systemd" / "system.conf.d"
    dropins: Dict[str, str] = {}
    if exists(dropins_dir):
        for p in sorted(dropins_dir.glob("*.conf")):
            dropins.update(parse_systemd_conf(p))
    keys = set(vendor) | set(local) | set(dropins) | CONF_KEYS
    out: Dict[str, Dict[str, Any]] = {}
    for k in keys:
        eff, src = vendor.get(k), "vendor"
        if k in local:
            eff, src = local[k], "etc"
        if k in dropins:
            eff, src = dropins[k], f"dropin:{src}"
        out[k] = {"vendor": vendor.get(k), "etc": local.get(k),
                  "dropin": dropins.get(k), "effective": eff, "source": src}
    return out

# ---------------------- cgroup v2 ----------------------
def parse_cpu_max(val: Optional[str]) -> Tuple[Optional[float], Optional[int], Optional[int], str]:
    if not val:
        return (None, None, None, "unknown")
    parts = val.split()
    if not parts:
        return (None, None, None, "unknown")
    if parts[0] == "max":
        period = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        return (None, None, period, "max")
    try:
        quota = int(parts[0])
        period = int(parts[1]) if len(parts) > 1 else 100000
        if period <= 0:
            return (None, quota, period, "limit")
        return (quota/period, quota, period, "limit")
    except Exception:
        return (None, None, None, "unknown")

def read_v2_limits(dirpath: Path) -> Dict[str, Any]:
    mem = read_first_line(dirpath / "memory.max")
    pids = read_first_line(dirpath / "pids.max")
    cpu = read_first_line(dirpath / "cpu.max")
    ratio, quota, period, mode = parse_cpu_max(cpu)
    return {
        "memory.max": mem,
        "pids.max": pids,
        "cpu.max": cpu,
        "cpu.mode": mode,
        "cpu.ratio": ratio,
        "cpu.quota": quota,
        "cpu.period": period,
    }

def compare_v2(child: Dict[str, Any], parent: Dict[str, Any]) -> Dict[str, bool]:
    diffs: Dict[str, bool] = {}
    diffs["memory.max"] = (child.get("memory.max") != parent.get("memory.max"))
    diffs["pids.max"] = (child.get("pids.max") != parent.get("pids.max"))
    if child.get("cpu.mode") != parent.get("cpu.mode"):
        diffs["cpu.max"] = True
    elif child.get("cpu.mode") == "limit":
        cr, pr = child.get("cpu.ratio"), parent.get("cpu.ratio")
        diffs["cpu.max"] = (cr is None) != (pr is None) or (cr is not None and pr is not None and abs(cr - pr) > 1e-9)
    else:
        diffs["cpu.max"] = False
    return diffs

def walk_v2(root: Path) -> Dict[str, Dict[str, Any]]:
    cgroot = root / "sys" / "fs" / "cgroup"
    if not exists(cgroot):
        cgroot = root / "cgroup"
    results: Dict[str, Dict[str, Any]] = {}
    seeds = [cgroot / "system.slice", cgroot / "user.slice", cgroot / "machine.slice"]
    if not any(exists(s) for s in seeds):
        seeds = [cgroot]
    for ts in seeds:
        if not exists(ts):
            continue
        stack = [ts]
        while stack:
            cur = stack.pop()
            for sub in list_dirs(cur):
                parent_l = read_v2_limits(cur)
                limits = read_v2_limits(sub)
                diffs = compare_v2(limits, parent_l)
                name = sub.name
                etype = "unit" if (name.endswith(".service") or name.endswith(".scope")) else ("slice" if name.endswith(".slice") else "dir")
                rel = str(sub.relative_to(root))
                results[rel] = {"type": etype, "limits": limits, "diff": diffs, "parent": str(cur.relative_to(root))}
                stack.append(sub)
    return results

# ---------------------- cgroup v1 ----------------------
def read_v1_vals(cur: Path, files: List[str]) -> Dict[str, Optional[str]]:
    return {fn: read_first_line(cur / fn) for fn in files}

def v1_cpu_mode_ratio(vals: Dict[str, Optional[str]]) -> Tuple[str, Optional[float]]:
    try:
        q = int(vals.get("cpu.cfs_quota_us") or "-1")
    except Exception:
        q = -1
    try:
        p = int(vals.get("cpu.cfs_period_us") or "100000")
    except Exception:
        p = 100000
    if q == -1:
        return "max", None
    if q > 0 and p > 0:
        return "limit", q / p
    return "unknown", None

def walk_v1(root: Path) -> Dict[str, Dict[str, Any]]:
    """
    Walk v1 controllers (cpu, memory, pids) and compare each dir vs its parent.
    Return entries keyed by "<relative_path>::<controller>".
    """
    cgr = root / "sys" / "fs" / "cgroup"
    if not exists(cgr):
        cgr = root / "cgroup"
    controllers = {
        "cpu": ["cpu.cfs_quota_us", "cpu.cfs_period_us"],
        "memory": ["memory.limit_in_bytes", "memory.use_hierarchy"],
        "pids": ["pids.max"],
    }
    results: Dict[str, Dict[str, Any]] = {}
    for ctrl, files in controllers.items():
        base = cgr / ctrl
        if not exists(base):
            dprint(f"controller {ctrl} missing at {base}")
            continue
        seeds = [base / "system.slice"] if exists(base / "system.slice") else [base]
        for seed in seeds:
            stack = [seed]
            while stack:
                cur = stack.pop()
                vals = read_v1_vals(cur, files)
                parent = cur.parent if cur != base else None
                diffs: Dict[str, bool] = {}
                parent_vals = {}
                if parent and exists(parent):
                    parent_vals = read_v1_vals(parent, files)
                    for fn in files:
                        diffs[fn] = (vals.get(fn) != parent_vals.get(fn))
                    if ctrl == "cpu":
                        cm, cr = v1_cpu_mode_ratio(vals)
                        pm, pr = v1_cpu_mode_ratio(parent_vals)
                        diffs["cpu"] = (cm != pm) or (cm == "limit" and pr is not None and cr is not None and abs(cr - pr) > 1e-9)
                else:
                    for fn in files:
                        diffs[fn] = False
                    if ctrl == "cpu":
                        diffs["cpu"] = False

                key = f"{str(cur.relative_to(root))}::{ctrl}"
                cmode, cratio = v1_cpu_mode_ratio(vals) if ctrl == "cpu" else ("", None)
                results[key] = {
                    "type": f"v1:{ctrl}",
                    "limits": {
                        **vals,
                        **({"cpu.mode": cmode, "cpu.ratio": cratio} if ctrl == "cpu" else {})
                    },
                    "diff": diffs,
                    "parent": str(parent.relative_to(root)) if parent else None,
                }

                for sub in list_dirs(cur):
                    if sub.name in (".", ".."):
                        continue
                    stack.append(sub)
    return results

def _v1_parse_mem_limit(val: Optional[str]) -> Optional[int]:
    """Return None for unlimited, else integer bytes."""
    if val is None:
        return None
    s = str(val).strip().lower()
    if s == "max":
        return None
    try:
        n = int(s, 10)
    except Exception:
        return None
    # Treat absurdly large (v1 "unlimited") as unlimited
    if n >= (1 << 60):
        return None
    return n

def v1_effective_memory_limit(path_only: str, results: Dict[str, Dict[str, Any]]) -> Optional[int]:
    """
    Compute the effective memory limit applied to a cgroup (bytes or None if unlimited).
    Rule of thumb for v1:
      - If hierarchy is enabled up the ancestor chain, the effective limit is min(self, ancestors with limits).
      - If we encounter an ancestor with memory.use_hierarchy == 0, stop considering ancestors beyond that node.
    """
    # Start with this node's raw limit
    key = f"{path_only}::memory"
    info = results.get(key)
    if not info:
        return None
    eff = _v1_parse_mem_limit(info["limits"].get("memory.limit_in_bytes"))

    # Walk up while parent's hierarchy is enabled
    cur = path_only
    while True:
        parent = results.get(f"{cur}::memory", {}).get("parent")
        if not parent:
            break
        pinfo = results.get(f"{parent}::memory")
        if not pinfo:
            break
        useh = str(pinfo["limits"].get("memory.use_hierarchy") or "").strip() == "1"
        if not useh:
            break
        plim = _v1_parse_mem_limit(pinfo["limits"].get("memory.limit_in_bytes"))
        if plim is not None:
            if eff is None:
                eff = plim
            else:
                eff = min(eff, plim)
        cur = parent
    return eff

def v1_effective_cpu_ratio(path_only: str, results: Dict[str, Dict[str, Any]]) -> Optional[float]:
    """
    Effective CPU (in CPUs) for v1 cpu controller: hierarchical min of ratios among ancestors
    that are in 'limit' mode. 'unlimited' is treated as no bound.
    """
    key = f"{path_only}::cpu"
    info = results.get(key)
    if not info:
        return None
    # Start with child's declared ratio (None = unlimited/no bound)
    mode = info["limits"].get("cpu.mode")
    ratio = info["limits"].get("cpu.ratio")
    eff = ratio if mode == "limit" else None
    cur = path_only
    while True:
        parent = results.get(f"{cur}::cpu", {}).get("parent")
        if not parent:
            break
        pinfo = results.get(f"{parent}::cpu")
        if not pinfo:
            break
        pmode = pinfo["limits"].get("cpu.mode")
        pratio = pinfo["limits"].get("cpu.ratio")
        if pmode == "limit" and pratio is not None:
            if eff is None:
                eff = pratio
            else:
                eff = min(eff, pratio)
        cur = parent
    return eff

def _v1_parse_pids(val: Optional[str]) -> Optional[int]:
    """Return None for unlimited (max/None), else integer."""
    if val is None:
        return None
    s = str(val).strip().lower()
    if s == "max":
        return None
    try:
        return int(s, 10)
    except Exception:
        return None

def v1_effective_pids_max(path_only: str, results: Dict[str, Dict[str, Any]]) -> Optional[int]:
    """
    Effective pids.max in v1: hierarchical min across ancestors (None=max/unlimited).
    """
    key = f"{path_only}::pids"
    info = results.get(key)
    if not info:
        return None
    eff = _v1_parse_pids(info["limits"].get("pids.max"))
    cur = path_only
    while True:
        parent = results.get(f"{cur}::pids", {}).get("parent")
        if not parent:
            break
        pinfo = results.get(f"{parent}::pids")
        if not pinfo:
            break
        pv = _v1_parse_pids(pinfo["limits"].get("pids.max"))
        if pv is not None:
            if eff is None:
                eff = pv
            else:
                eff = min(eff, pv)
        cur = parent
    return eff

# ---------------------- "origin of change" helpers ----------------------
def find_intro_v2(path: str, results: Dict[str, Dict[str, Any]], field: str) -> Tuple[str, Optional[str], Any, Any]:
    if path not in results:
        return path, None, None, None
    node_val = results[path]["limits"].get(field)
    cur = path
    while True:
        parent = results.get(cur, {}).get("parent")
        if not parent or parent not in results:
            return cur, parent, node_val, results.get(parent, {}).get("limits", {}).get(field) if parent else None
        parent_val = results[parent]["limits"].get(field)
        if parent_val == node_val:
            cur = parent
            continue
        return cur, parent, node_val, parent_val

def v1_effective_key(ctrl: str, limits: Dict[str, Any]) -> Any:
    if ctrl == "cpu":
        mode = limits.get("cpu.mode")
        ratio = limits.get("cpu.ratio")
        return ("cpu", mode, round(ratio, 12) if ratio is not None else None)
    if ctrl == "memory":
        return ("memory", limits.get("memory.limit_in_bytes"))
    if ctrl == "pids":
        return ("pids", limits.get("pids.max"))
    return None

def find_intro_v1(path_only: str, ctrl: str, results: Dict[str, Dict[str, Any]]) -> Tuple[str, Optional[str], Any, Any]:
    key = f"{path_only}::{ctrl}"
    if key not in results:
        return path_only, None, None, None
    node_tok = v1_effective_key(ctrl, results[key]["limits"])
    cur = path_only
    while True:
        parent = results.get(f"{cur}::{ctrl}", {}).get("parent")
        if not parent or f"{parent}::{ctrl}" not in results:
            parent_tok = v1_effective_key(ctrl, results.get(f"{parent}::{ctrl}", {}).get("limits", {})) if parent else None
            return cur, parent, node_tok, parent_tok
        parent_tok = v1_effective_key(ctrl, results[f"{parent}::{ctrl}"]["limits"])
        if parent_tok == node_tok:
            cur = parent
            continue
        return cur, parent, node_tok, parent_tok

# ---------------------- Detail printers ----------------------
def print_v1_detailed_for_path(path_only: str, results: Dict[str, Dict[str, Any]]) -> None:
    print("\n== Detailed limits for:", path_only)
    for ctrl in ["cpu", "memory", "pids"]:
        key = f"{path_only}::{ctrl}"
        if key not in results:
            continue
        info = results[key]
        parent = info.get("parent")
        limits = info["limits"]
        diffs = info["diff"]

        print(f"-- {ctrl} controller --")
        if ctrl == "cpu":
            if SUBSYSTEM_FILTER and SUBSYSTEM_FILTER != "cpu":
                continue
            q = limits.get("cpu.cfs_quota_us")
            p = limits.get("cpu.cfs_period_us")
            mode = limits.get("cpu.mode")
            ratio = limits.get("cpu.ratio")

            # Parent first
            pmode = pratio = pq = pp = None
            parent_eff_str = None
            if parent:
                plim = results.get(f"{parent}::{ctrl}", {}).get("limits", {})
                pmode = plim.get("cpu.mode")
                pratio = plim.get("cpu.ratio")
                pq = plim.get("cpu.cfs_quota_us"); pp = plim.get("cpu.cfs_period_us")
                # Color parent if it's the enforcing cap vs child
                parent_eff = pratio if pmode == "limit" else None
                parent_eff_str_raw = cpu_ratio_to_str(parent_eff)
                if parent_eff is not None and (
                    (mode != "limit") or (ratio is None) or (ratio > parent_eff + 1e-12)
                ):
                    parent_eff_str = c_yellow(parent_eff_str_raw)
                else:
                    parent_eff_str = parent_eff_str_raw
                print(f"   parent: {parent}")
                print(f"           quota={pq}, period={pp}, mode={pmode}, effective={parent_eff_str}")

            # Child with coloring rules (red if ignored, yellow if differs from parent)
            child_decl = ratio if mode == "limit" else None  # None means unlimited / no bound
            eff = v1_effective_cpu_ratio(path_only, results)
            child_decl_str_raw = cpu_ratio_to_str(child_decl)
            child_str = child_decl_str_raw
            child_ignored = (eff is not None) and (
                (child_decl is None) or (child_decl > eff + 1e-12)
            )
            child_diff_parent = (child_decl != pratio)  # covers None vs number
            if child_ignored:
                child_str = c_red(child_str)
            elif child_diff_parent:
                child_str = c_yellow(child_str)

            print(f"   child:  quota={q}, period={p}, mode={mode}, requested={child_str}, effective={cpu_ratio_to_str(eff)}")

            ch = (diffs.get('cpu', False)
                  or diffs.get('cpu.cfs_quota_us', False) or diffs.get('cpu.cfs_period_us', False))
            print(f"   changed: {changed_str(ch)}")
            intro, pintro, _, _ = find_intro_v1(path_only, "cpu", results)
            if pintro:
                print(f"   introduced at: {intro}  (parent {pintro})")

        elif ctrl == "memory":
            if SUBSYSTEM_FILTER and SUBSYSTEM_FILTER != "memory":
                continue
            val = limits.get("memory.limit_in_bytes")
            useh = limits.get("memory.use_hierarchy")
            eff = v1_effective_memory_limit(path_only, results)

            # Precompute parsed numeric limits for comparisons
            child_val = _v1_parse_mem_limit(val)
            parent_val = None

            if parent:
                plim = results.get(f"{parent}::{ctrl}", {}).get("limits", {})
                pv = plim.get("memory.limit_in_bytes")
                puseh = plim.get("memory.use_hierarchy")
                parent_val = _v1_parse_mem_limit(pv)

                parent_str = human_bytes(pv)
                # Highlight parent if it is the enforcing constraint
                if eff is not None and parent_val is not None and eff == parent_val and (child_val is None or child_val > parent_val):
                    parent_str = c_yellow(parent_str)

                print(f"   parent: {parent}")
                print(f"           limit={pv} ({parent_str})")
                print(f"           use_hierarchy={puseh}")

            # Child coloring rules:
            #  - RED if child is ignored (looser than effective cap)
            #  - YELLOW if child differs from parent (but is not ignored)
            child_str = human_bytes(val)
            child_ignored = (eff is not None and child_val is not None and child_val > eff)
            child_diff_parent = (child_val != parent_val)  # treats None (unlimited) naturally
            if child_ignored:
                child_str = c_red(child_str)
            elif child_diff_parent:
                child_str = c_yellow(child_str)

            print(f"   child:  limit={val} ({child_str})")
            print(f"           use_hierarchy={useh}")

            # Effective memory limit considering hierarchy
            eff_str = "unlimited" if eff is None else human_bytes(str(eff))
            print(f"   effective (applied): {eff_str}")

            ch = diffs.get('memory.limit_in_bytes', False)
            if parent:
                ch = ch or diffs.get('memory.use_hierarchy', False)
            print(f"   changed: {changed_str(ch)}")
            intro, pintro, _, _ = find_intro_v1(path_only, "memory", results)
            if pintro:
                print(f"   introduced at: {intro}  (parent {pintro})")
        elif ctrl == "pids":
            if SUBSYSTEM_FILTER and SUBSYSTEM_FILTER != "pids":
                continue
            val = limits.get("pids.max")
            eff = v1_effective_pids_max(path_only, results)

            # Parent first (highlight if enforcing cap)
            parent_val = None
            if parent:
                plim = results.get(f"{parent}::{ctrl}", {}).get("limits", {})
                pv = plim.get("pids.max")
                parent_val = _v1_parse_pids(pv)
                ppretty = "unlimited" if parent_val is None else parent_val
                if eff is not None and parent_val is not None and eff == parent_val:
                    ppretty = c_yellow(str(ppretty))
                print(f"   parent: {parent}")
                print(f"           pids.max={pv} ({ppretty})")

            # Child coloring rules (red if ignored, yellow if different from parent)
            child_val = _v1_parse_pids(val)
            cpretty_raw = "unlimited" if child_val is None else child_val
            cpretty = str(cpretty_raw)
            child_ignored = (eff is not None and (child_val is None or child_val > eff))
            child_diff_parent = (child_val != parent_val)
            if child_ignored:
                cpretty = c_red(cpretty)
            elif child_diff_parent:
                cpretty = c_yellow(cpretty)
            print(f"   child:  pids.max={val} ({cpretty})")

            # Effective applied
            eff_str = "unlimited" if eff is None else str(eff)
            print(f"   effective (applied): {eff_str}")

            ch = diffs.get('pids.max', False)
            print(f"   changed: {changed_str(ch)}")
            intro, pintro, _, _ = find_intro_v1(path_only, "pids", results)
            if pintro:
                print(f"   introduced at: {intro}  (parent {pintro})")

def print_v2_detailed_for_path(path: str, results: Dict[str, Dict[str, Any]]) -> None:
    info = results.get(path)
    if not info:
        return
    parent = info.get("parent")
    l = info["limits"]
    print("\n== Detailed limits for:", path)

    # ---------- helpers for v2 effective values ----------
    def _v2_parse_bytes(val):
        if val is None:
            return None
        s = str(val).strip().lower()
        if s == "max":
            return None
        try:
            n = int(s, 10)
        except Exception:
            return None
        if n >= (1 << 60):  # treat absurdly large as unlimited
            return None
        return n

    def v2_effective_memory_max(p):
        eff = _v2_parse_bytes(results[p]["limits"].get("memory.max"))
        cur = p
        while True:
            par = results.get(cur, {}).get("parent")
            if not par or par not in results:
                break
            pv = _v2_parse_bytes(results[par]["limits"].get("memory.max"))
            if pv is not None:
                eff = pv if eff is None else min(eff, pv)
            cur = par
        return eff

    def _v2_parse_pids(val):
        if val is None:
            return None
        s = str(val).strip().lower()
        if s == "max":
            return None
        try:
            return int(s, 10)
        except Exception:
            return None

    def v2_effective_pids_max(p):
        eff = _v2_parse_pids(results[p]["limits"].get("pids.max"))
        cur = p
        while True:
            par = results.get(cur, {}).get("parent")
            if not par or par not in results:
                break
            pv = _v2_parse_pids(results[par]["limits"].get("pids.max"))
            if pv is not None:
                eff = pv if eff is None else min(eff, pv)
            cur = par
        return eff

    def v2_effective_cpu_ratio(p):
        mode = results[p]["limits"].get("cpu.mode")
        ratio = results[p]["limits"].get("cpu.ratio") if mode == "limit" else None
        eff = ratio
        cur = p
        while True:
            par = results.get(cur, {}).get("parent")
            if not par or par not in results:
                break
            pmode = results[par]["limits"].get("cpu.mode")
            pratio = results[par]["limits"].get("cpu.ratio") if pmode == "limit" else None
            if pratio is not None:
                eff = pratio if eff is None else min(eff, pratio)
            cur = par
        return eff

    # ---------- memory ----------
    if not SUBSYSTEM_FILTER or SUBSYSTEM_FILTER == "memory":
        print(f"-- memory --")
        cm = l.get("memory.max")
        child_val = _v2_parse_bytes(cm)
        pm = None
        parent_val = None
        if parent:
            pl = results.get(parent, {}).get("limits", {})
            pm = pl.get("memory.max")
            parent_val = _v2_parse_bytes(pm)
            pstr = human_bytes(pm)
            eff = v2_effective_memory_max(path)
            if eff is not None and parent_val is not None and eff == parent_val and (child_val is None or child_val > parent_val):
                pstr = c_yellow(pstr)
            print(f"   parent: {parent}")
            print(f"           memory.max={pm} ({pstr})")
        eff = v2_effective_memory_max(path)
        cstr = human_bytes(cm)
        child_ignored = (eff is not None and child_val is not None and child_val > eff)
        child_diff_parent = (child_val != parent_val)
        if child_ignored:
            cstr = c_red(cstr)
        elif child_diff_parent:
            cstr = c_yellow(cstr)
        print(f"   child:  memory.max={cm} ({cstr})")
        eff_str = "unlimited" if eff is None else human_bytes(str(eff))
        print(f"   effective (applied): {eff_str}")
        print(f"   changed: {changed_str(info['diff'].get('memory.max', False))}")
        intro, pintro, _, _ = find_intro_v2(path, results, "memory.max")
        if pintro:
            print(f"   introduced at: {intro}  (parent {pintro})")

    # ---------- pids ----------
    if not SUBSYSTEM_FILTER or SUBSYSTEM_FILTER == "pids":
        print(f"-- pids --")
        cp = l.get("pids.max")
        child_val = _v2_parse_pids(cp)
        pp = None
        parent_val = None
        if parent:
            pl = results.get(parent, {}).get("limits", {})
            pp = pl.get("pids.max")
            parent_val = _v2_parse_pids(pp)
            ppretty = "unlimited" if parent_val is None else str(parent_val)
            effp = v2_effective_pids_max(path)
            if effp is not None and parent_val is not None and effp == parent_val and (child_val is None or child_val > parent_val):
                ppretty = c_yellow(ppretty)
            print(f"   parent: {parent}")
            print(f"           pids.max={pp} ({ppretty})")
        effp = v2_effective_pids_max(path)
        cpretty = "unlimited" if child_val is None else str(child_val)
        child_ignored = (effp is not None and (child_val is None or child_val > effp))
        child_diff_parent = (child_val != parent_val)
        if child_ignored:
            cpretty = c_red(cpretty)
        elif child_diff_parent:
            cpretty = c_yellow(cpretty)
        print(f"   child:  pids.max={cp} ({cpretty})")
        effp_str = "unlimited" if effp is None else str(effp)
        print(f"   effective (applied): {effp_str}")
        print(f"   changed: {changed_str(info['diff'].get('pids.max', False))}")
        intro, pintro, _, _ = find_intro_v2(path, results, "pids.max")
        if pintro:
            print(f"   introduced at: {intro}  (parent {pintro})")

    # ---------- cpu ----------
    if not SUBSYSTEM_FILTER or SUBSYSTEM_FILTER == "cpu":
        print(f"-- cpu --")
        pratio = None
        pmode = None
        if parent:
            pl = results.get(parent, {}).get("limits", {})
            pmode = pl.get("cpu.mode")
            pratio = pl.get("cpu.ratio") if pmode == "limit" else None
            p_eff_str_raw = cpu_ratio_to_str(pratio)
            child_mode = l.get("cpu.mode")
            child_ratio = l.get("cpu.ratio") if child_mode == "limit" else None
            if pratio is not None and (child_mode != "limit" or child_ratio is None or child_ratio > pratio + 1e-12):
                p_eff_str = c_yellow(p_eff_str_raw)
            else:
                p_eff_str = p_eff_str_raw
            print(f"   parent: {parent}")
            print(f"           cpu.max={pl.get('cpu.max')} (effective {p_eff_str})")
        effc = v2_effective_cpu_ratio(path)
        mode = l.get("cpu.mode")
        ratio = l.get("cpu.ratio") if mode == "limit" else None
        child_decl_str = cpu_ratio_to_str(ratio)
        child_ignored = (effc is not None) and ((mode != "limit") or (ratio is None) or (ratio > effc + 1e-12))
        child_diff_parent = (ratio != pratio)
        if child_ignored:
            child_decl_str = c_red(child_decl_str)
        elif child_diff_parent:
            child_decl_str = c_yellow(child_decl_str)
        print(f"   child:  cpu.max={l.get('cpu.max')} (requested {child_decl_str}, effective {cpu_ratio_to_str(effc)})")
        print(f"   changed: {changed_str(info['diff'].get('cpu.max', False))}")
        intro, pintro, _, _ = find_intro_v2(path, results, "cpu.max")
        if pintro:
            print(f"   introduced at: {intro}  (parent {pintro})")

# ---------------------- main ----------------------
def main():
    global VERBOSE, DEBUG, UNIT_FILTER, USE_COLOR, SUBSYSTEM_FILTER
    ap = argparse.ArgumentParser(description="Check cgroup changes from defaults in sosreport")
    ap.add_argument("-v", action="store_true", help="Verbose")
    ap.add_argument("-d", action="store_true", help="Debug")
    ap.add_argument("-u", metavar="UNIT", help="Filter by substring in unit/slice path")
    ap.add_argument("--no-color", action="store_true", help="Disable colored output")
    ap.add_argument("--summary", action="store_true", help="Show snapshot-wide cgroup and mount counts")
    ap.add_argument(
        "--subsystem", choices=["cpu", "memory", "pids"], help="Limit output to one subsystem controller"
    )
    args = ap.parse_args()
    VERBOSE, DEBUG, UNIT_FILTER = args.v, args.d, args.u
    SUBSYSTEM_FILTER = args.subsystem
    USE_COLOR = not args.no_color and sys.stdout.isatty() and (os.environ.get("NO_COLOR") is None)

    if args.summary:
        report_cgroup_summary(ROOT)
        return 0

    print("== chk_cg: cgroup change detector (sosreport mode) ==")
    cgv = detect_cgv(ROOT)
    print(f"Detected cgroup version: {cgv}\n")

    # Systemd manager defaults
    print("-- systemd manager defaults (effective vs vendor) --")
    mgr = layered_systemd_defaults()
    overrides = []
    for k in sorted(CONF_KEYS):
        v = mgr.get(k, {})
        if v.get("effective") is not None and v.get("effective") != v.get("vendor"):
            overrides.append((k, v))
    if overrides:
        for k, v in overrides:
            src = v.get("source", "?")
            print(f"* {k}: effective={v['effective']}  [vendor={v['vendor']}]  via {src}")
    else:
        print("No manager default overrides detected (or not present in snapshot).")
    print()

    specific = looks_like_specific_unit(UNIT_FILTER)

    # Cgroup analysis
    if cgv == "v2":
        results = walk_v2(ROOT)
        if not results:
            print("No cgroup v2 data found.")
            return 0
        deviants = []
        for path, info in results.items():
            if info["type"] in ("unit", "slice", "dir") and any(info["diff"].values()):
                if match_unit(path):
                    deviants.append((path, info))
        print("-- cgroup v2 deviations from parent --")
        if not deviants:
            msg = "None found"
            if UNIT_FILTER:
                msg += f" (after filter: {UNIT_FILTER})"
            print(msg + ".")
        else:
            for path, info in sorted(deviants):
                tags = [k for k, v in info["diff"].items() if v]
                print(f"* {path} [{info['type']}] changed: {', '.join(tags)}")
                if VERBOSE and not specific:
                    parent_limits = results.get(info.get("parent",""), {}).get("limits", {})
                    l = info["limits"]
                    if "memory.max" in tags:
                        print(f"    memory.max: {l.get('memory.max')} (parent {parent_limits.get('memory.max')})")
                    if "pids.max" in tags:
                        print(f"    pids.max:   {l.get('pids.max')} (parent {parent_limits.get('pids.max')})")
                    if "cpu.max" in tags:
                        print(f"    cpu.max:    {l.get('cpu.max')} (parent {parent_limits.get('cpu.max')}); ratios child={l.get('cpu.ratio')} parent={parent_limits.get('cpu.ratio')}")
        if specific:
            targets = [p for p in results.keys() if UNIT_FILTER in p]
            for t in sorted(targets):
                print_v2_detailed_for_path(t, results)
        return 0

    if cgv == "v1":
        results = walk_v1(ROOT)
        if not results:
            print("No cgroup v1 controller data found.")
            return 0
        print("-- cgroup v1 deviations (per controller vs parent) --")
        deviants = []
        for key, info in results.items():
            path_only = key.split("::", 1)[0]
            if any(info.get("diff", {}).values()) and match_unit(path_only):
                deviants.append((key, info))
        if not deviants:
            msg = "None found"
            if UNIT_FILTER:
                msg += f" (after filter: {UNIT_FILTER})"
            print(msg + ".")
        else:
            for key, info in sorted(deviants):
                tags = [k for k, v in info.get("diff", {}).items() if v]
                print(f"* {key} changed: {', '.join(tags)}")
                if VERBOSE and not looks_like_specific_unit(UNIT_FILTER):
                    print(f"    limits: {info['limits']} (parent: {info.get('parent')})")
        # For v1, allow detailed view for any substring filter (not only *.service/*.scope/*.slice).
        if UNIT_FILTER:
            paths = sorted({k.split("::",1)[0] for k in results if UNIT_FILTER in k})
            for path_only in paths:
                print_v1_detailed_for_path(path_only, results)
        return 0

    print("-- skipping cgroup scan: unknown cgroup version --")
    return 0

if __name__ == "__main__":
    sys.exit(main())

