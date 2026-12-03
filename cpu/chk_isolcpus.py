#!/usr/bin/env python3
"""
chk_isolcpus.py — Assess CPU isolation from a sosreport or a live system.

Looks at kernel cmdline, sysfs, TuneD cpu-partitioning/realtime, systemd
CPUAffinity, IRQ placement, SMT siblings, and NUMA housekeeping, then reports
whether isolation is optimal, present-but-incomplete, broken, or absent.

Usage:
    chk_isolcpus.py [--path SOSROOT] [-v] [--no-color] [--irq-limit N]

    --path       sosreport root or filesystem root (default: .)
    -v           extra sources, leaking IRQs, SMT/NUMA detail
    --no-color   disable ANSI colors
    --irq-limit  max leaking device IRQs to list (default: 8; -v lists more)

Exit codes:
    0  OPTIMAL
    1  SUBOPTIMAL / NOT CONFIGURED / BROKEN
    2  could not read enough CPU topology or cmdline data
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys
from dataclasses import dataclass, field


ISOLCPUS_FLAGS = ("nohz", "domain", "managed_irq")
TUNED_ISO_PROFILES = (
    "cpu-partitioning",
    "cpu-partitioning-powersave",
    "realtime",
    "realtime-virtual-host",
    "realtime-virtual-guest",
    "nfv",
    "nfv-host",
    "nfv-guest",
)
# Local APIC / architecture vectors — expected on every CPU, including isolated.
NON_DEVICE_IRQ_KEYS = {
    "NMI", "LOC", "SPU", "PMI", "IWI", "RTR", "RES", "CAL", "TLB",
    "TRM", "THR", "DFR", "MCE", "MCP", "HYP", "HRE", "HVS", "ERR",
    "MIS", "PIN", "NPI", "PIW", "PMN", "SYS", "NRG",
}

STATUS_ORDER = ("FAIL", "WARN", "PASS", "INFO", "SKIP")


# ---------------------------------------------------------------------------
# Color / formatting
# ---------------------------------------------------------------------------

def use_color(no_color: bool) -> bool:
    return (
        not no_color
        and sys.stdout.isatty()
        and os.environ.get("NO_COLOR") is None
    )


def _c(enabled: bool, code: str, text: str) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def c_status(enabled: bool, status: str) -> str:
    codes = {
        "PASS": "32",
        "WARN": "33",
        "FAIL": "31",
        "SKIP": "2",
        "INFO": "36",
    }
    return _c(enabled, codes.get(status, "0"), f"[{status}]")


def c_verdict(enabled: bool, verdict: str) -> str:
    codes = {
        "OPTIMAL": "1;32",
        "SUBOPTIMAL": "1;33",
        "NOT CONFIGURED": "1;33",
        "BROKEN": "1;31",
    }
    return _c(enabled, codes.get(verdict, "1"), verdict)


# ---------------------------------------------------------------------------
# Filesystem helpers
# ---------------------------------------------------------------------------

def read_text(path: str) -> str | None:
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def read_strip(path: str) -> str | None:
    t = read_text(path)
    if t is None:
        return None
    return t.strip()


def join_root(root: str, *parts: str) -> str:
    return os.path.join(root, *parts)


def first_file(root: str, rels: list[str]) -> tuple[str | None, str | None]:
    """Return (contents, relative path) for the first existing file."""
    for rel in rels:
        text = read_text(join_root(root, rel))
        if text is not None:
            return text, rel
    return None, None


def first_glob(root: str, pattern: str) -> str | None:
    hits = sorted(glob.glob(join_root(root, pattern)))
    return hits[0] if hits else None


# ---------------------------------------------------------------------------
# CPU lists and masks
# ---------------------------------------------------------------------------

_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]+$")


def format_cpulist(cpus: set[int] | None) -> str:
    if cpus is None:
        return "-"
    ordered = sorted(cpus)
    if not ordered:
        return "(none)"
    parts: list[str] = []
    lo = hi = ordered[0]
    for c in ordered[1:]:
        if c == hi + 1:
            hi = c
        else:
            parts.append(str(lo) if lo == hi else f"{lo}-{hi}")
            lo = hi = c
    parts.append(str(lo) if lo == hi else f"{lo}-{hi}")
    return ",".join(parts)


def parse_cpulist(s: str | None, all_cpus: set[int] | None = None) -> set[int]:
    """Parse kernel sysfs cpulist (0-3,7) or 'all'."""
    out: set[int] = set()
    if not s:
        return out
    text = s.strip()
    if not text or text == "-":
        return out
    if text.lower() == "all":
        return set(all_cpus or ())
    for part in text.split(","):
        tok = part.strip()
        if not tok:
            continue
        if "-" in tok:
            a, _, b = tok.partition("-")
            try:
                lo, hi = int(a), int(b)
            except ValueError:
                continue
            if lo <= hi:
                out.update(range(lo, hi + 1))
            else:
                out.update(range(hi, lo + 1))
        else:
            try:
                out.add(int(tok))
            except ValueError:
                continue
    return out


def parse_systemd_cpulist(s: str | None, all_cpus: set[int] | None = None) -> set[int]:
    """systemd CPUAffinity= is space-separated (ranges allowed on recent systemd)."""
    if not s:
        return set()
    text = s.strip()
    if not text:
        return set()
    return parse_cpulist(",".join(text.replace(",", " ").split()), all_cpus)


def hex_mask_to_cpus(raw: str | None) -> set[int]:
    """
    Kernel /proc IRQ affinity and tuned.non_isolcpus hex masks.

    Comma-separated words are printed high-CPU-block first; reverse so word 0
    is CPUs 0..bits-1. A single hex token uses bit 0 = CPU 0.
    """
    if not raw:
        return set()
    s = raw.strip()
    if not s or s == "-":
        return set()
    if "," in s:
        words = [t.strip() for t in s.split(",") if t.strip()]
        if not words or not all(_HEX_TOKEN_RE.match(t) for t in words):
            return set()
        max_hex_len = max(len(w) for w in words)
        bits_per_word = max_hex_len * 4
        norm = [w.zfill(max_hex_len) for w in words]
        norm.reverse()
        cpus: set[int] = set()
        for wi, ww in enumerate(norm):
            v = int(ww, 16)
            for b in range(bits_per_word):
                if v & (1 << b):
                    cpus.add(wi * bits_per_word + b)
        return cpus
    if _HEX_TOKEN_RE.match(s):
        try:
            val = int(s, 16)
        except ValueError:
            return set()
        return {i for i in range(max(val.bit_length(), 1)) if (val >> i) & 1}
    return set()


def split_isolcpus_value(value: str) -> tuple[list[str], str]:
    flags: list[str] = []
    cpu_parts: list[str] = []
    for tok in value.split(","):
        t = tok.strip()
        if not t:
            continue
        if t in ISOLCPUS_FLAGS:
            flags.append(t)
        else:
            cpu_parts.append(t)
    return flags, ",".join(cpu_parts)


def parse_cmdline(text: str | None) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if not text:
        return out
    for tok in text.split():
        if "=" in tok:
            k, _, v = tok.partition("=")
            out.setdefault(k, []).append(v)
        else:
            out.setdefault(tok, []).append("")
    return out


def cmdline_joined(params: dict[str, list[str]], key: str) -> str | None:
    vals = params.get(key)
    if not vals:
        return None
    return ",".join(v for v in vals if v)


def cmdline_present(params: dict[str, list[str]], key: str) -> bool:
    return key in params


# ---------------------------------------------------------------------------
# Topology / config loaders
# ---------------------------------------------------------------------------

def load_online_present(root: str) -> tuple[set[int], set[int], list[str]]:
    notes: list[str] = []
    online_txt, rel = first_file(root, [
        "sys/devices/system/cpu/online",
    ])
    present_txt, _ = first_file(root, ["sys/devices/system/cpu/present"])
    online = parse_cpulist(online_txt)
    present = parse_cpulist(present_txt)
    if online:
        notes.append(f"online from {rel}")
    if not online:
        cpuinfo = read_text(join_root(root, "proc/cpuinfo"))
        if cpuinfo:
            ids = [int(m.group(1)) for m in re.finditer(r"^processor\s*:\s*(\d+)", cpuinfo, re.M)]
            if ids:
                online = set(ids)
                notes.append("online from proc/cpuinfo")
    if not online:
        path = join_root(root, "proc/interrupts")
        text = read_text(path)
        if text:
            header = text.splitlines()[0] if text.splitlines() else ""
            n = len([p for p in header.split() if p.upper().startswith("CPU")])
            if n:
                online = set(range(n))
                notes.append("online inferred from proc/interrupts columns")
    if not online:
        lscpu_path = first_glob(root, "sos_commands/*/lscpu")
        if not lscpu_path:
            lscpu_path = first_glob(root, "sos_commands/*/*/lscpu")
        text = read_text(lscpu_path) if lscpu_path else None
        if text:
            m = re.search(r"^On-line CPU\(s\) list:\s*(\S+)", text, re.M)
            if m:
                online = parse_cpulist(m.group(1))
                notes.append("online from lscpu")
            if not online:
                m = re.search(r"^CPU\(s\):\s*(\d+)", text, re.M)
                if m:
                    online = set(range(int(m.group(1))))
                    notes.append("online from lscpu CPU(s) count")
    if not present:
        present = set(online)
    return online, present, notes


def load_sysfs_cpulist(root: str, rel: str) -> set[int]:
    return parse_cpulist(read_strip(join_root(root, rel)))


def load_thread_sibling_groups(root: str) -> list[set[int]]:
    pattern = join_root(root, "sys/devices/system/cpu/cpu[0-9]*/topology/thread_siblings_list")
    groups: list[set[int]] = []
    seen: set[frozenset[int]] = set()
    for path in sorted(glob.glob(pattern)):
        cpus = parse_cpulist(read_strip(path))
        if not cpus:
            continue
        key = frozenset(cpus)
        if key in seen:
            continue
        seen.add(key)
        groups.append(cpus)
    return groups


def parse_lscpu_nodes(text: str) -> dict[int, set[int]]:
    nodes: dict[int, set[int]] = {}
    for m in re.finditer(r"^NUMA node(\d+) CPU\(s\):\s*(\S.*)$", text, re.M):
        cpus = parse_cpulist(m.group(2).strip())
        if cpus:
            nodes[int(m.group(1))] = cpus
    return nodes


def parse_numactl_hardware_nodes(text: str) -> dict[int, set[int]]:
    nodes: dict[int, set[int]] = {}
    pat = re.compile(r"^\s*node\s+(\d+)\s+cpus:\s*(.*)$")
    for line in text.splitlines():
        m = pat.match(line)
        if not m:
            continue
        cpus: set[int] = set()
        for tok in m.group(2).split():
            try:
                cpus.add(int(tok))
            except ValueError:
                continue
        if cpus:
            nodes[int(m.group(1))] = cpus
    return nodes


def load_node_cpus(root: str) -> dict[int, set[int]]:
    base = join_root(root, "sys/devices/system/node")
    nodes: dict[int, set[int]] = {}
    for node_dir in sorted(glob.glob(os.path.join(base, "node[0-9]*"))):
        m = re.search(r"node(\d+)$", os.path.basename(node_dir))
        if not m:
            continue
        cpus = parse_cpulist(read_strip(os.path.join(node_dir, "cpulist")))
        if cpus:
            nodes[int(m.group(1))] = cpus
    if nodes:
        return nodes
    npath = first_glob(root, "sos_commands/numa/numactl*hardware*")
    text = read_text(npath) if npath else None
    if text:
        nodes = parse_numactl_hardware_nodes(text)
        if nodes:
            return nodes
    lscpu_candidates = [join_root(root, "sos_commands/processor/lscpu")]
    found = first_glob(root, "sos_commands/*/lscpu")
    if found:
        lscpu_candidates.append(found)
    for path in lscpu_candidates:
        text = read_text(path)
        if not text:
            continue
        nodes = parse_lscpu_nodes(text)
        if nodes:
            return nodes
    return {}


def load_tuned(root: str, all_cpus: set[int]) -> tuple[str | None, set[int], set[int], str | None]:
    """Return (profile, isolated_cores, no_balance_cores, source)."""
    profile = None
    src = None
    text, rel = first_file(root, [
        "etc/tuned/active_profile",
        "sos_commands/tuned/tuned-adm_active",
        "sos_commands/tuned/tuned-adm_profile",
    ])
    if text:
        src = rel
        line = text.strip().splitlines()[-1].strip() if text.strip() else ""
        line = re.sub(r"^Current active profile:\s*", "", line, flags=re.I)
        if line and "no current active profile" not in line.lower():
            profile = line.split()[0] if line.split() else line

    isolated: set[int] = set()
    no_balance: set[int] = set()
    var_files = [
        "etc/tuned/cpu-partitioning-variables.conf",
        "etc/tuned/cpu-partitioning-powersave-variables.conf",
        "etc/tuned/realtime-variables.conf",
        "etc/tuned/realtime-virtual-host-variables.conf",
        "etc/tuned/realtime-virtual-guest-variables.conf",
        "etc/tuned/nfv-host-variables.conf",
        "etc/tuned/nfv-guest-variables.conf",
    ]
    kv_re = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$")
    for rel in var_files:
        text = read_text(join_root(root, rel))
        if not text:
            continue
        vals: dict[str, str] = {}
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            m = kv_re.match(line)
            if not m:
                continue
            vals[m.group(1)] = m.group(2)
        iso_raw = vals.get("isolated_cores", "")
        # Skip TuneD helper placeholders that were never expanded.
        if iso_raw and "${" not in iso_raw:
            isolated |= parse_cpulist(iso_raw, all_cpus)
        nb_raw = vals.get("no_balance_cores", "")
        if nb_raw and "${" not in nb_raw:
            no_balance |= parse_cpulist(nb_raw, all_cpus)
    return profile, isolated, no_balance, src


def _ini_manager_key(text: str, key: str) -> str | None:
    in_manager = False
    last: str | None = None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            in_manager = s.lower() == "[manager]"
            continue
        if not in_manager or not s or s.startswith("#") or s.startswith(";"):
            continue
        if "=" not in s:
            continue
        k, _, v = s.partition("=")
        if k.strip() == key:
            last = v.strip()
    return last


def load_systemd_cpu_affinity(root: str, all_cpus: set[int]) -> tuple[set[int] | None, str | None]:
    """Layer vendor system.conf, /etc/system.conf, then drop-ins (lexical)."""
    effective: str | None = None
    src: str | None = None
    files: list[tuple[str, str]] = []
    for rel in (
        "usr/lib/systemd/system.conf",
        "etc/systemd/system.conf",
    ):
        text = read_text(join_root(root, rel))
        if text is not None:
            files.append((rel, text))
    drop_dirs = [
        "usr/lib/systemd/system.conf.d",
        "run/systemd/system.conf.d",
        "etc/systemd/system.conf.d",
    ]
    drop_files: list[str] = []
    for drel in drop_dirs:
        drop_files.extend(sorted(glob.glob(join_root(root, drel, "*.conf"))))
    for path in drop_files:
        text = read_text(path)
        if text is None:
            continue
        rel = os.path.relpath(path, root)
        files.append((rel, text))
    for rel, text in files:
        val = _ini_manager_key(text, "CPUAffinity")
        if val is not None:
            effective = val
            src = rel
    if effective is None:
        return None, None
    if effective == "":
        return set(), src
    return parse_systemd_cpulist(effective, all_cpus), src


def load_pid1_allowed(root: str) -> set[int] | None:
    text = read_text(join_root(root, "proc/1/status"))
    if not text:
        return None
    m = re.search(r"^Cpus_allowed_list:\s*(\S+)", text, re.M)
    if not m:
        return None
    return parse_cpulist(m.group(1))


def load_cpuset_isolated(root: str) -> set[int]:
    return parse_cpulist(read_strip(join_root(root, "sys/fs/cgroup/cpuset.cpus.isolated")))


def parse_interrupts(root: str) -> tuple[int, list[tuple[str, list[int], str]]]:
    path = join_root(root, "proc/interrupts")
    text = read_text(path)
    if not text:
        return 0, []
    lines = text.splitlines()
    if not lines:
        return 0, []
    header_parts = lines[0].split()
    n = len([p for p in header_parts if p.upper().startswith("CPU")])
    rows: list[tuple[str, list[int], str]] = []
    for line in lines[1:]:
        m = re.match(r"^\s*([^:]+):\s+(.*)$", line.rstrip())
        if not m:
            continue
        irq_key = m.group(1).strip()
        parts = m.group(2).split()
        counts: list[int] = []
        i = 0
        while i < len(parts) and len(counts) < n:
            try:
                counts.append(int(parts[i]))
            except ValueError:
                break
            i += 1
        desc = " ".join(parts[i:]).strip()
        rows.append((irq_key, counts, desc))
    return n, rows


def load_irq_affinity(root: str, irq_key: str) -> str | None:
    if not irq_key.isdigit():
        return None
    return read_strip(join_root(root, "proc/irq", irq_key, "smp_affinity_list"))


def load_sysctl_map(root: str) -> dict[str, str]:
    text, _ = first_file(root, [
        "sos_commands/kernel/sysctl_-a",
        "sos_commands/kernel/sysctl--a",
    ])
    out: dict[str, str] = {}
    if not text:
        return out
    for line in text.splitlines():
        if " = " not in line:
            continue
        k, _, v = line.partition(" = ")
        k = k.strip()
        if k:
            out[k] = v.strip()
    return out


def load_irqbalance_banned(root: str, all_cpus: set[int]) -> tuple[set[int] | None, str | None]:
    text, rel = first_file(root, [
        "etc/sysconfig/irqbalance",
        "etc/default/irqbalance",
    ])
    if text is None:
        return None, None
    banned: set[int] = set()
    found = False
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            continue
        k, _, v = s.partition("=")
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k in {"IRQBALANCE_BANNED_CPULIST", "IRQBALANCE_BANNED_CPUS_LIST"}:
            banned |= parse_cpulist(v, all_cpus)
            found = True
        elif k == "IRQBALANCE_BANNED_CPUS" and v:
            banned |= hex_mask_to_cpus(v)
            found = True
    if not found:
        return None, rel
    return banned, rel


# ---------------------------------------------------------------------------
# State + checks
# ---------------------------------------------------------------------------

@dataclass
class Check:
    status: str
    title: str
    detail: str = ""


@dataclass
class IsoState:
    root: str
    cmdline: str
    params: dict[str, list[str]]
    online: set[int]
    present: set[int]
    isolcpus: set[int]
    isolcpus_flags: list[str]
    nohz_full_cmd: set[int]
    rcu_nocbs_cmd: set[int]
    irqaffinity_cmd: set[int]
    irqaffinity_set: bool
    kthread_cpus: set[int]
    sysfs_isolated: set[int]
    sysfs_nohz_full: set[int]
    cpuset_isolated: set[int]
    tuned_profile: str | None
    tuned_isolated: set[int]
    tuned_no_balance: set[int]
    tuned_src: str | None
    systemd_affinity: set[int] | None
    systemd_src: str | None
    pid1_allowed: set[int] | None
    isolated: set[int]
    no_balance: set[int]
    housekeeping: set[int]
    sibling_groups: list[set[int]]
    node_cpus: dict[int, set[int]]
    irq_ncpus: int
    irq_rows: list[tuple[str, list[int], str]]
    default_smp_affinity: set[int]
    sysctl: dict[str, str]
    irqbalance_banned: set[int] | None
    irqbalance_src: str | None
    notes: list[str] = field(default_factory=list)


def build_state(root: str) -> IsoState:
    notes: list[str] = []
    cmdline_txt, _ = first_file(root, ["proc/cmdline", "proc/cmdline.bak"])
    cmdline = (cmdline_txt or "").replace("\n", " ").strip()
    params = parse_cmdline(cmdline)

    online, present, onotes = load_online_present(root)
    notes.extend(onotes)
    universe = online or present

    flags: list[str] = []
    isol_raw_parts: list[str] = []
    for val in params.get("isolcpus", []):
        f, cpu_part = split_isolcpus_value(val)
        flags.extend(f)
        if cpu_part:
            isol_raw_parts.append(cpu_part)
    isolcpus = parse_cpulist(",".join(isol_raw_parts), universe)
    # Preserve flag order, unique.
    isolcpus_flags = list(dict.fromkeys(flags))

    nohz_full_cmd = parse_cpulist(cmdline_joined(params, "nohz_full"), universe)
    rcu_nocbs_cmd = parse_cpulist(cmdline_joined(params, "rcu_nocbs"), universe)
    irqaff_raw = cmdline_joined(params, "irqaffinity")
    irqaffinity_set = irqaff_raw is not None
    irqaffinity_cmd = parse_cpulist(irqaff_raw, universe)
    kthread_cpus = parse_cpulist(cmdline_joined(params, "kthread_cpus"), universe)

    non_iso_hex = cmdline_joined(params, "tuned.non_isolcpus")
    tuned_hk = hex_mask_to_cpus(non_iso_hex) if non_iso_hex else set()

    sysfs_isolated = load_sysfs_cpulist(root, "sys/devices/system/cpu/isolated")
    sysfs_nohz_full = load_sysfs_cpulist(root, "sys/devices/system/cpu/nohz_full")
    cpuset_isolated = load_cpuset_isolated(root)

    tuned_profile, tuned_isolated, tuned_no_balance, tuned_src = load_tuned(root, universe)
    systemd_affinity, systemd_src = load_systemd_cpu_affinity(root, universe)
    pid1_allowed = load_pid1_allowed(root)

    isolated = isolcpus | sysfs_isolated | cpuset_isolated | tuned_isolated
    if not isolated:
        isolated = set(nohz_full_cmd or sysfs_nohz_full)
    if tuned_hk and universe:
        isolated |= universe - tuned_hk
    bound = present | online
    if bound:
        isolated &= bound

    no_balance = set(isolcpus) | set(tuned_no_balance) | set(cpuset_isolated)
    if online:
        housekeeping = (online - isolated)
    else:
        housekeeping = set()

    sibling_groups = load_thread_sibling_groups(root)
    node_cpus = load_node_cpus(root)
    irq_ncpus, irq_rows = parse_interrupts(root)
    default_aff = hex_mask_to_cpus(read_strip(join_root(root, "proc/irq/default_smp_affinity")))
    sysctl = load_sysctl_map(root)
    irqbalance_banned, irqbalance_src = load_irqbalance_banned(root, universe)

    return IsoState(
        root=root,
        cmdline=cmdline,
        params=params,
        online=online,
        present=present,
        isolcpus=isolcpus,
        isolcpus_flags=isolcpus_flags,
        nohz_full_cmd=nohz_full_cmd,
        rcu_nocbs_cmd=rcu_nocbs_cmd,
        irqaffinity_cmd=irqaffinity_cmd,
        irqaffinity_set=irqaffinity_set,
        kthread_cpus=kthread_cpus,
        sysfs_isolated=sysfs_isolated,
        sysfs_nohz_full=sysfs_nohz_full,
        cpuset_isolated=cpuset_isolated,
        tuned_profile=tuned_profile,
        tuned_isolated=tuned_isolated,
        tuned_no_balance=tuned_no_balance,
        tuned_src=tuned_src,
        systemd_affinity=systemd_affinity,
        systemd_src=systemd_src,
        pid1_allowed=pid1_allowed,
        isolated=isolated,
        no_balance=no_balance,
        housekeeping=housekeeping,
        sibling_groups=sibling_groups,
        node_cpus=node_cpus,
        irq_ncpus=irq_ncpus,
        irq_rows=irq_rows,
        default_smp_affinity=default_aff,
        sysctl=sysctl,
        irqbalance_banned=irqbalance_banned,
        irqbalance_src=irqbalance_src,
        notes=notes,
    )


def isolation_configured(st: IsoState) -> bool:
    if st.isolated:
        return True
    if st.isolcpus or st.nohz_full_cmd or st.rcu_nocbs_cmd or st.sysfs_isolated:
        return True
    if st.sysfs_nohz_full or st.cpuset_isolated or st.tuned_isolated:
        return True
    if st.tuned_profile and any(p in st.tuned_profile for p in TUNED_ISO_PROFILES):
        return True
    return False


def _covers(have: set[int], need: set[int]) -> bool:
    return bool(need) and need <= have


def check_housekeeping(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "Housekeeping CPUs", "no isolated set declared")
    if not st.online:
        return Check("SKIP", "Housekeeping CPUs", "online CPU list unknown")
    if not st.housekeeping:
        return Check(
            "FAIL",
            "Housekeeping CPUs",
            "every online CPU is isolated; the kernel needs at least one housekeeping CPU",
        )
    extra = ""
    if len(st.housekeeping) == 1:
        extra = " (only one; nohz_full offload is heavy on a single CPU)"
        return Check(
            "WARN",
            "Housekeeping CPUs",
            f"{format_cpulist(st.housekeeping)}{extra}",
        )
    return Check("PASS", "Housekeeping CPUs", format_cpulist(st.housekeeping))


def check_nohz(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "nohz_full covers isolated CPUs")
    have = st.sysfs_nohz_full or st.nohz_full_cmd
    src = "sysfs" if st.sysfs_nohz_full else "cmdline"
    if not have:
        return Check(
            "FAIL",
            "nohz_full covers isolated CPUs",
            "not set; isolated CPUs still get the scheduler tick",
        )
    if _covers(have, st.isolated & st.online if st.online else st.isolated):
        extra = ""
        extra_cpus = have - st.isolated
        if extra_cpus:
            extra = f"; also includes {format_cpulist(extra_cpus)}"
        return Check("PASS", "nohz_full covers isolated CPUs", f"{format_cpulist(have)} ({src}){extra}")
    missing = (st.isolated & (st.online or st.isolated)) - have
    return Check(
        "FAIL",
        "nohz_full covers isolated CPUs",
        f"{src} {format_cpulist(have)}; missing {format_cpulist(missing)}",
    )


def check_rcu(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "rcu_nocbs covers isolated CPUs")
    have = st.rcu_nocbs_cmd
    if not have and (st.nohz_full_cmd or st.sysfs_nohz_full):
        implied = st.sysfs_nohz_full or st.nohz_full_cmd
        if _covers(implied, st.isolated & st.online if st.online else st.isolated):
            return Check(
                "WARN",
                "rcu_nocbs covers isolated CPUs",
                "not explicit; nohz_full implies RCU offload on recent kernels "
                "(TuneD still sets both)",
            )
    if not have:
        return Check(
            "FAIL",
            "rcu_nocbs covers isolated CPUs",
            "not set; RCU callbacks can still run on isolated CPUs",
        )
    if _covers(have, st.isolated & st.online if st.online else st.isolated):
        return Check("PASS", "rcu_nocbs covers isolated CPUs", format_cpulist(have))
    missing = (st.isolated & (st.online or st.isolated)) - have
    return Check(
        "FAIL",
        "rcu_nocbs covers isolated CPUs",
        f"{format_cpulist(have)}; missing {format_cpulist(missing)}",
    )


def check_scheduler_domain(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "Scheduler domain isolation")
    have = st.no_balance
    flags = st.isolcpus_flags
    if have and (st.isolated & (st.online or st.isolated)) <= have:
        flag_s = ",".join(flags) if flags else "isolcpus/no_balance"
        return Check(
            "PASS",
            "Scheduler domain isolation",
            f"{format_cpulist(have)} ({flag_s})",
        )
    if have:
        missing = (st.isolated & (st.online or st.isolated)) - have
        return Check(
            "WARN",
            "Scheduler domain isolation",
            f"no_balance/isolcpus {format_cpulist(have)}; "
            f"remaining isolated CPUs still load-balanced: {format_cpulist(missing)}",
        )
    return Check(
        "WARN",
        "Scheduler domain isolation",
        "isolcpus/no_balance_cores not set; CFS can still load-balance among "
        "isolated CPUs (RHEL cpu-partitioning default unless no_balance_cores is set)",
    )


def check_managed_irq_flag(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "isolcpus=managed_irq")
    if "managed_irq" in st.isolcpus_flags:
        return Check("PASS", "isolcpus=managed_irq", "best-effort managed-IRQ avoidance enabled")
    return Check(
        "WARN",
        "isolcpus=managed_irq",
        "not set; managed device IRQs may still fire on isolated CPUs",
    )


def check_irqaffinity(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "irqaffinity is housekeeping")
    if not st.irqaffinity_set:
        return Check(
            "WARN",
            "irqaffinity is housekeeping",
            "cmdline irqaffinity= not set",
        )
    if not st.housekeeping:
        return Check("SKIP", "irqaffinity is housekeeping", "no housekeeping CPUs")
    extra = st.irqaffinity_cmd & st.isolated
    if extra:
        return Check(
            "FAIL",
            "irqaffinity is housekeeping",
            f"{format_cpulist(st.irqaffinity_cmd)} includes isolated {format_cpulist(extra)}",
        )
    if st.irqaffinity_cmd and st.irqaffinity_cmd <= st.housekeeping:
        return Check("PASS", "irqaffinity is housekeeping", format_cpulist(st.irqaffinity_cmd))
    if not st.irqaffinity_cmd:
        return Check("WARN", "irqaffinity is housekeeping", "empty irqaffinity=")
    return Check(
        "WARN",
        "irqaffinity is housekeeping",
        f"{format_cpulist(st.irqaffinity_cmd)} is not a subset of housekeeping "
        f"{format_cpulist(st.housekeeping)}",
    )


def check_userspace_affinity(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "Userspace kept off isolated CPUs")
    bits: list[str] = []
    ok = False
    if st.no_balance and (st.isolated & (st.online or st.isolated)) <= st.no_balance:
        bits.append(f"isolcpus/no_balance {format_cpulist(st.no_balance)}")
        ok = True
    if st.systemd_affinity is not None:
        if st.systemd_affinity and st.systemd_affinity.isdisjoint(st.isolated):
            bits.append(f"systemd CPUAffinity={format_cpulist(st.systemd_affinity)} ({st.systemd_src})")
            ok = True
        elif not st.systemd_affinity:
            bits.append(f"systemd CPUAffinity empty ({st.systemd_src})")
        else:
            leak = st.systemd_affinity & st.isolated
            bits.append(
                f"systemd CPUAffinity includes isolated {format_cpulist(leak)} ({st.systemd_src})"
            )
    if st.pid1_allowed is not None:
        if st.pid1_allowed and st.pid1_allowed.isdisjoint(st.isolated):
            bits.append(f"pid1 Cpus_allowed_list={format_cpulist(st.pid1_allowed)}")
            ok = True
        elif st.pid1_allowed:
            leak = st.pid1_allowed & st.isolated
            # isolcpus does not shrink pid1's allowed mask; that is expected.
            if st.no_balance:
                bits.append(
                    f"pid1 still allowed isolated {format_cpulist(leak)} "
                    "(normal with isolcpus-only)"
                )
            else:
                bits.append(f"pid1 Cpus_allowed_list includes isolated {format_cpulist(leak)}")
    if ok:
        return Check("PASS", "Userspace kept off isolated CPUs", "; ".join(bits) if bits else "")
    if bits:
        return Check("FAIL", "Userspace kept off isolated CPUs", "; ".join(bits))
    return Check(
        "FAIL",
        "Userspace kept off isolated CPUs",
        "no isolcpus/no_balance, no systemd CPUAffinity, and no pid1 restriction found",
    )


def check_tuned(st: IsoState) -> Check:
    if not isolation_configured(st):
        return Check("SKIP", "TuneD isolation profile")
    if st.tuned_profile:
        low = st.tuned_profile.lower()
        if any(p in low for p in TUNED_ISO_PROFILES):
            extra = ""
            if st.tuned_isolated:
                extra = f"; isolated_cores={format_cpulist(st.tuned_isolated)}"
            if st.tuned_no_balance:
                extra += f"; no_balance_cores={format_cpulist(st.tuned_no_balance)}"
            return Check(
                "PASS",
                "TuneD isolation profile",
                f"{st.tuned_profile} ({st.tuned_src or 'tuned'}){extra}",
            )
        return Check(
            "INFO",
            "TuneD isolation profile",
            f"active profile is {st.tuned_profile} (not cpu-partitioning/realtime/nfv)",
        )
    return Check(
        "INFO",
        "TuneD isolation profile",
        "no TuneD cpu-partitioning/realtime profile detected",
    )


def _irq_counts_on(counts: list[int], cpus: set[int]) -> int:
    total = 0
    for cpu, n in enumerate(counts):
        if cpu in cpus:
            total += n
    return total


def check_device_irqs(st: IsoState, irq_limit: int, verbose: bool) -> list[Check]:
    if not st.isolated:
        return [Check("SKIP", "Device IRQs on isolated CPUs")]
    if not st.irq_rows:
        return [Check("SKIP", "Device IRQs on isolated CPUs", "proc/interrupts not found")]
    isolated = st.isolated
    leaks_count: list[tuple[int, str, str]] = []
    leaks_aff: list[tuple[str, str, str]] = []
    loc_hk = loc_iso = 0
    saw_affinity = False
    for key, counts, desc in st.irq_rows:
        if key == "LOC":
            loc_hk += _irq_counts_on(counts, st.housekeeping)
            loc_iso += _irq_counts_on(counts, isolated)
            continue
        if key in NON_DEVICE_IRQ_KEYS or not key.isdigit():
            continue
        on_iso = _irq_counts_on(counts, isolated)
        if on_iso:
            leaks_count.append((on_iso, key, desc))
        aff_raw = load_irq_affinity(st.root, key)
        if aff_raw is None:
            continue
        saw_affinity = True
        aff = parse_cpulist(aff_raw)
        hit = aff & isolated
        if hit:
            leaks_aff.append((key, format_cpulist(hit), desc))

    checks: list[Check] = []
    if loc_hk or loc_iso:
        if st.housekeeping and loc_hk and loc_iso >= 0.5 * loc_hk:
            checks.append(Check(
                "WARN",
                "Local timer (LOC) on isolated CPUs",
                f"isolated={loc_iso} housekeeping={loc_hk}; tick looks active on isolated CPUs",
            ))
        else:
            checks.append(Check(
                "PASS",
                "Local timer (LOC) on isolated CPUs",
                f"isolated={loc_iso} housekeeping={loc_hk}",
            ))

    leaks_count.sort(key=lambda x: x[0], reverse=True)
    if not leaks_count:
        checks.append(Check("PASS", "Device IRQs firing on isolated CPUs", "none in proc/interrupts"))
    else:
        show = leaks_count if verbose else leaks_count[:irq_limit]
        listed = ", ".join(f"{k}({n}{':' + d if d else ''})" for n, k, d in show)
        more = ""
        if not verbose and len(leaks_count) > irq_limit:
            more = f" … +{len(leaks_count) - irq_limit} more (use -v)"
        checks.append(Check(
            "WARN",
            "Device IRQs firing on isolated CPUs",
            f"{len(leaks_count)} IRQ(s): {listed}{more}",
        ))

    if not saw_affinity:
        checks.append(Check(
            "SKIP",
            "Device IRQ affinity includes isolated CPUs",
            "proc/irq/<n>/smp_affinity_list not found",
        ))
    elif leaks_aff:
        show_a = leaks_aff if verbose else leaks_aff[:irq_limit]
        listed = ", ".join(f"{k}[{cpus}]" for k, cpus, _d in show_a)
        more = ""
        if not verbose and len(leaks_aff) > irq_limit:
            more = f" … +{len(leaks_aff) - irq_limit} more"
        checks.append(Check(
            "WARN",
            "Device IRQ affinity includes isolated CPUs",
            f"{len(leaks_aff)} IRQ(s): {listed}{more}",
        ))
    else:
        checks.append(Check(
            "PASS",
            "Device IRQ affinity includes isolated CPUs",
            "no numeric IRQ smp_affinity_list intersects isolated CPUs",
        ))
    return checks


def check_default_affinity(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "default_smp_affinity")
    if not st.default_smp_affinity:
        return Check("SKIP", "default_smp_affinity", "proc/irq/default_smp_affinity missing")
    leak = st.default_smp_affinity & st.isolated
    if leak:
        return Check(
            "WARN",
            "default_smp_affinity",
            f"{format_cpulist(st.default_smp_affinity)} includes isolated {format_cpulist(leak)}",
        )
    return Check("PASS", "default_smp_affinity", format_cpulist(st.default_smp_affinity))


def check_smt(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "SMT siblings isolated together")
    if cmdline_present(st.params, "nosmt"):
        return Check("PASS", "SMT siblings isolated together", "nosmt on cmdline")
    if not st.sibling_groups:
        return Check("SKIP", "SMT siblings isolated together", "topology/thread_siblings_list missing")
    splits: list[str] = []
    for g in st.sibling_groups:
        if len(g) < 2:
            continue
        iso = g & st.isolated
        hk = g - st.isolated
        if iso and hk:
            splits.append(
                f"{format_cpulist(g)} isolated={format_cpulist(iso)} housekeeping={format_cpulist(hk)}"
            )
    if not splits:
        smt = any(len(g) >= 2 for g in st.sibling_groups)
        if not smt:
            return Check("PASS", "SMT siblings isolated together", "no SMT siblings (1 thread/core)")
        return Check("PASS", "SMT siblings isolated together", "each sibling group is fully isolated or fully housekeeping")
    return Check(
        "WARN",
        "SMT siblings isolated together",
        f"{len(splits)} split group(s): " + "; ".join(splits[:6]),
    )


def check_numa(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "Housekeeping CPU per NUMA node")
    if not st.node_cpus:
        return Check("SKIP", "Housekeeping CPU per NUMA node", "NUMA topology not found")
    if len(st.node_cpus) == 1:
        nid = next(iter(st.node_cpus))
        hk = st.node_cpus[nid] & st.housekeeping
        if hk:
            return Check("PASS", "Housekeeping CPU per NUMA node", f"node{nid} housekeeping {format_cpulist(hk)}")
        return Check("WARN", "Housekeeping CPU per NUMA node", f"node{nid} has no housekeeping CPU")
    missing: list[str] = []
    ok: list[str] = []
    for nid in sorted(st.node_cpus):
        cpus = st.node_cpus[nid]
        if not (cpus & st.isolated) and not (cpus & st.housekeeping):
            continue
        hk = cpus & st.housekeeping
        if hk:
            ok.append(f"node{nid}:{format_cpulist(hk)}")
        else:
            missing.append(f"node{nid} (cpus {format_cpulist(cpus)})")
    if missing:
        return Check(
            "WARN",
            "Housekeeping CPU per NUMA node",
            "no housekeeping on " + ", ".join(missing),
        )
    return Check("PASS", "Housekeeping CPU per NUMA node", ", ".join(ok) if ok else "ok")


def check_nosoftlockup(st: IsoState) -> Check:
    if not isolation_configured(st):
        return Check("SKIP", "nosoftlockup")
    if cmdline_present(st.params, "nosoftlockup"):
        return Check("PASS", "nosoftlockup", "cmdline")
    return Check("WARN", "nosoftlockup", "not on cmdline (TuneD cpu-partitioning sets this)")


def check_watchdog(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "Watchdog off isolated CPUs")
    nmi = st.sysctl.get("kernel.nmi_watchdog")
    wd = st.sysctl.get("kernel.watchdog")
    if nmi is None:
        nmi = read_strip(join_root(st.root, "proc/sys/kernel/nmi_watchdog"))
    if wd is None:
        wd = read_strip(join_root(st.root, "proc/sys/kernel/watchdog"))
    mask_raw = st.sysctl.get("kernel.watchdog_cpumask")
    if mask_raw is None:
        mask_raw = read_strip(join_root(st.root, "proc/sys/kernel/watchdog_cpumask"))
    mask = hex_mask_to_cpus(mask_raw) if mask_raw else set()
    if nmi is None and wd is None and not mask:
        return Check("SKIP", "Watchdog off isolated CPUs", "sysctl/sysfs not found")
    if nmi in {"0", "off"} or wd in {"0", "off"}:
        return Check("PASS", "Watchdog off isolated CPUs", f"nmi_watchdog={nmi} watchdog={wd}")
    if mask and mask.isdisjoint(st.isolated):
        return Check("PASS", "Watchdog off isolated CPUs", f"watchdog_cpumask={format_cpulist(mask)}")
    leak = mask & st.isolated if mask else st.isolated
    return Check(
        "WARN",
        "Watchdog off isolated CPUs",
        f"nmi_watchdog={nmi} watchdog={wd} mask_on_isolated={format_cpulist(leak)}",
    )


def check_irqbalance(st: IsoState) -> Check:
    if not st.isolated:
        return Check("SKIP", "irqbalance bans isolated CPUs")
    if st.irqbalance_banned is None:
        return Check("SKIP", "irqbalance bans isolated CPUs", "irqbalance config not found")
    if not st.irqbalance_banned:
        return Check(
            "WARN",
            "irqbalance bans isolated CPUs",
            f"no banned CPUs in {st.irqbalance_src}",
        )
    missing = (st.isolated & (st.online or st.isolated)) - st.irqbalance_banned
    if missing:
        return Check(
            "WARN",
            "irqbalance bans isolated CPUs",
            f"banned {format_cpulist(st.irqbalance_banned)}; not banned: {format_cpulist(missing)}",
        )
    return Check(
        "PASS",
        "irqbalance bans isolated CPUs",
        f"{format_cpulist(st.irqbalance_banned)} ({st.irqbalance_src})",
    )


def check_consistency(st: IsoState) -> list[Check]:
    if not st.isolated:
        return []
    checks: list[Check] = []
    if st.tuned_isolated and st.isolcpus and st.isolcpus != st.tuned_isolated:
        if st.isolcpus < st.tuned_isolated:
            checks.append(Check(
                "INFO",
                "TuneD isolated_cores vs isolcpus",
                f"isolated_cores={format_cpulist(st.tuned_isolated)} "
                f"isolcpus/no_balance={format_cpulist(st.isolcpus)} "
                "(no_balance is allowed to be a subset)",
            ))
        else:
            checks.append(Check(
                "WARN",
                "TuneD isolated_cores vs isolcpus",
                f"isolated_cores={format_cpulist(st.tuned_isolated)} "
                f"isolcpus={format_cpulist(st.isolcpus)}",
            ))
    if st.nohz_full_cmd and st.rcu_nocbs_cmd and st.nohz_full_cmd != st.rcu_nocbs_cmd:
        checks.append(Check(
            "WARN",
            "nohz_full vs rcu_nocbs",
            f"nohz_full={format_cpulist(st.nohz_full_cmd)} "
            f"rcu_nocbs={format_cpulist(st.rcu_nocbs_cmd)}",
        ))
    return checks


def run_checks(st: IsoState, irq_limit: int, verbose: bool) -> list[Check]:
    checks: list[Check] = []
    if not isolation_configured(st):
        checks.append(Check(
            "INFO",
            "CPU isolation configured",
            "no isolcpus, nohz_full, rcu_nocbs, TuneD isolated_cores, or sysfs isolated CPUs",
        ))
        return checks
    checks.append(Check(
        "PASS",
        "CPU isolation configured",
        f"isolated={format_cpulist(st.isolated)} housekeeping={format_cpulist(st.housekeeping)}",
    ))
    checks.append(check_housekeeping(st))
    checks.append(check_nohz(st))
    checks.append(check_rcu(st))
    checks.append(check_scheduler_domain(st))
    checks.append(check_managed_irq_flag(st))
    checks.append(check_irqaffinity(st))
    checks.append(check_userspace_affinity(st))
    checks.append(check_tuned(st))
    checks.extend(check_device_irqs(st, irq_limit, verbose))
    checks.append(check_default_affinity(st))
    checks.append(check_smt(st))
    checks.append(check_numa(st))
    checks.append(check_nosoftlockup(st))
    checks.append(check_watchdog(st))
    checks.append(check_irqbalance(st))
    checks.extend(check_consistency(st))
    return checks


def verdict_from(st: IsoState, checks: list[Check]) -> tuple[str, str]:
    if not isolation_configured(st):
        return "NOT CONFIGURED", "no CPU isolation knobs found"
    fails = [c for c in checks if c.status == "FAIL"]
    warns = [c for c in checks if c.status == "WARN"]
    if any(c.title == "Housekeeping CPUs" and c.status == "FAIL" for c in fails):
        return "BROKEN", "no housekeeping CPU left"
    if fails:
        return "SUBOPTIMAL", "; ".join(c.title for c in fails[:4])
    if warns:
        return "SUBOPTIMAL", "; ".join(c.title for c in warns[:4])
    return "OPTIMAL", "housekeeping, tick, RCU, IRQs, and userspace isolation look complete"


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def print_report(st: IsoState, checks: list[Check], verbose: bool, color: bool) -> str:
    print(f"CPU isolation  (path: {st.root})")
    print()
    print("CPUs")
    print(f"  present              : {format_cpulist(st.present)}")
    print(f"  online               : {format_cpulist(st.online)}")
    print(f"  isolated             : {format_cpulist(st.isolated)}")
    print(f"  no_balance / isolcpus: {format_cpulist(st.no_balance)}")
    print(f"  housekeeping         : {format_cpulist(st.housekeeping)}")
    print()
    print("Sources")
    iso_disp = format_cpulist(st.isolcpus) if st.isolcpus else "(not set)"
    if st.isolcpus_flags:
        iso_disp += f"  flags={','.join(st.isolcpus_flags)}"
    print(f"  isolcpus             : {iso_disp}")
    print(f"  nohz_full (cmdline)  : {format_cpulist(st.nohz_full_cmd) if st.nohz_full_cmd else '(not set)'}")
    print(f"  nohz_full (sysfs)    : {format_cpulist(st.sysfs_nohz_full) if st.sysfs_nohz_full else '(not set)'}")
    print(f"  rcu_nocbs            : {format_cpulist(st.rcu_nocbs_cmd) if st.rcu_nocbs_cmd else '(not set)'}")
    print(f"  irqaffinity          : {format_cpulist(st.irqaffinity_cmd) if st.irqaffinity_set else '(not set)'}")
    if st.kthread_cpus:
        print(f"  kthread_cpus         : {format_cpulist(st.kthread_cpus)}")
    print(f"  sysfs isolated       : {format_cpulist(st.sysfs_isolated) if st.sysfs_isolated else '(not set)'}")
    print(f"  cpuset.cpus.isolated : {format_cpulist(st.cpuset_isolated) if st.cpuset_isolated else '(not set)'}")
    print(f"  TuneD profile        : {st.tuned_profile or '(not set)'}")
    if st.tuned_isolated:
        print(f"  TuneD isolated_cores : {format_cpulist(st.tuned_isolated)}")
    if st.tuned_no_balance:
        print(f"  TuneD no_balance     : {format_cpulist(st.tuned_no_balance)}")
    sa = format_cpulist(st.systemd_affinity) if st.systemd_affinity is not None else "(not set)"
    print(f"  systemd CPUAffinity  : {sa}" + (f"  [{st.systemd_src}]" if st.systemd_src else ""))
    print(f"  pid1 allowed         : {format_cpulist(st.pid1_allowed) if st.pid1_allowed is not None else '(not set)'}")
    extras = []
    for flag in ("nosoftlockup", "nosmt", "rcu_nocb_poll"):
        if cmdline_present(st.params, flag):
            extras.append(flag)
    if cmdline_joined(st.params, "intel_pstate"):
        extras.append(f"intel_pstate={cmdline_joined(st.params, 'intel_pstate')}")
    if extras:
        print(f"  extra cmdline        : {' '.join(extras)}")
    if verbose and st.cmdline:
        print()
        print("  cmdline:")
        print(f"    {st.cmdline}")
    if verbose and st.notes:
        print()
        print("  notes:")
        for n in st.notes:
            print(f"    - {n}")
    print()
    print("Checks")
    for c in checks:
        line = f"  {c_status(color, c.status)} {c.title}"
        if c.detail:
            line += f" — {c.detail}"
        print(line)
    print()
    verdict, why = verdict_from(st, checks)
    nfail = sum(1 for c in checks if c.status == "FAIL")
    nwarn = sum(1 for c in checks if c.status == "WARN")
    npass = sum(1 for c in checks if c.status == "PASS")
    print(f"Verdict: {c_verdict(color, verdict)}  (pass={npass} warn={nwarn} fail={nfail})")
    print(f"  {why}")
    return verdict


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check whether CPU isolation is optimally configured (sosreport or live /)."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Path to sosreport root or filesystem root (default: .)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show cmdline, topology notes, and more leaking IRQs",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors",
    )
    parser.add_argument(
        "--irq-limit",
        type=int,
        default=8,
        metavar="N",
        help="Max leaking device IRQs to list without -v (default: 8)",
    )
    args = parser.parse_args()
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        print(f"Error: {root} is not a directory", file=sys.stderr)
        return 2
    if args.irq_limit < 1:
        print("Error: --irq-limit must be >= 1", file=sys.stderr)
        return 2

    st = build_state(root)
    if not st.online and not st.cmdline:
        print(
            f"Error: no CPU topology or kernel cmdline under {root} "
            "(need proc/cmdline and/or sys/devices/system/cpu/online)",
            file=sys.stderr,
        )
        return 2

    color = use_color(args.no_color)
    irq_limit = args.irq_limit if not args.verbose else max(args.irq_limit, 50)
    checks = run_checks(st, irq_limit=irq_limit, verbose=args.verbose)
    verdict = print_report(st, checks, verbose=args.verbose, color=color)
    return 0 if verdict == "OPTIMAL" else 1


if __name__ == "__main__":
    sys.exit(main())
