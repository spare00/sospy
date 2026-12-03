#!/usr/bin/env python3
"""
chk_node_stall.py - Why is this node slow when CPU and memory look fine?

Answers the node-level question that container/pod inventory tools cannot:
when tasks are blocked in the kernel rather than short of resources.

Sections:
  * load vs CPU idle          - high load with idle CPUs means blocked, not busy
  * blocked task profile      - D-state WCHAN histogram, matched against known
                                kernel contention points (the headline check)
  * reclaim profile           - separates global reclaim from memcg-only reclaim
  * VFS cache / slab          - unbounded dentry growth on large-memory nodes
  * mounts and shrinkers      - superblock count drives shrinker walk cost
  * cgroups                   - live vs dying memcgs
  * memory headroom           - per-zone free vs watermarks

Run from the sosreport root:

    chk_node_stall.py
    chk_node_stall.py --path /path/to/sosreport-foo -v
"""

import argparse
import glob
import os
import re
import sys
from collections import Counter, defaultdict

DEFAULT_TOP = 20
DEFAULT_WIDTH = 160

# A node is "blocked, not busy" when load is high while CPUs sit idle.
IDLE_PCT_SUSPICIOUS = 50.0
LOAD_PER_CPU_WARN = 0.5

# Blocked-task counts that are worth calling out.
DSTATE_WARN = 10
DSTATE_CRIT = 30

# Dentry cache object count that indicates the cache has never been reclaimed.
DENTRY_WARN = 10_000_000
DENTRY_CRIT = 40_000_000

# Superblock/shrinker count above which memcg slab reclaim walks get expensive.
SHRINKER_WARN = 1000

OK, WARN, CRIT, INFO = "ok", "warn", "crit", "info"

# Known kernel contention points, keyed by the symbol seen in WCHAN.
# (names, label, explanation, severity)
# Order matters: the first group that matches wins.
SIGNATURES = [
    (("prealloc_memcg_shrinker", "unregister_shrinker", "alloc_shrinker_info",
      "register_shrinker_prepared", "free_prealloced_shrinker", "synchronize_shrinkers",
      "shrink_slab", "expand_shrinker_info"),
     "shrinker_rwsem",
     "global shrinker_rwsem (mm/shrinker.c:10): serializes memcg creation, "
     "mount/unmount and slab reclaim",
     CRIT),
    (("cleanup_net", "netdev_run_todo", "unregister_netdevice", "register_netdevice",
      "rtnl_lock", "copy_net_ns", "net_mutex"),
     "netns / RTNL",
     "network namespace teardown is single-threaded (cleanup_net) and RTNL is global",
     CRIT),
    (("cgroup_mutex", "cgroup_rmdir", "css_killed", "cgroup_kn_lock", "cgroup_attach",
      "cgroup_lock"),
     "cgroup_mutex",
     "global cgroup_mutex: cgroup create/destroy serialization",
     CRIT),
    (("percpu_down", "percpu_rwsem", "cpus_read_lock", "cpu_hotplug", "stop_machine"),
     "cpu hotplug / percpu_rwsem",
     "percpu rwsem or stop_machine: blocks all CPUs",
     CRIT),
    (("mmap_lock", "do_user_addr_fault", "vm_mmap", "exit_mmap", "__mmput", "mmput"),
     "mmap_lock",
     "per-mm mmap_lock: large address spaces serialize fault and teardown",
     WARN),
    (("jbd2", "xlog_", "xfs_log", "xfs_buf", "ext4_", "do_get_write_access"),
     "filesystem journal",
     "journal commit: usually storage latency underneath",
     WARN),
    (("io_schedule", "wait_on_page", "folio_wait", "wait_on_buffer", "submit_bio",
      "blk_mq", "blkdev", "bit_wait", "balance_dirty_pages"),
     "block I/O",
     "waiting on storage",
     WARN),
    (("synchronize_rcu", "rcu_barrier", "__wait_rcu", "synchronize_srcu"),
     "RCU grace period",
     "waiting for an RCU grace period; often a symptom of a stalled CPU elsewhere",
     WARN),
    (("msleep", "schedule_timeout", "usleep_range"),
     "timed sleep",
     "explicit sleep, usually a retry loop",
     INFO),
    (("futex", "do_wait", "pipe_read", "pipe_write", "unix_stream", "sk_wait",
      "inet_csk", "ep_poll", "poll_schedule", "do_sigtimedwait"),
     "IPC / socket wait",
     "ordinary wait, not usually a stall",
     INFO),
]


class Palette:
    CODES = {OK: "\033[32m", WARN: "\033[33m", CRIT: "\033[31m", INFO: "\033[36m",
             "bold": "\033[1m", "dim": "\033[2m"}

    def __init__(self, enabled):
        self.enabled = enabled

    def __call__(self, text, style):
        if not self.enabled or style not in self.CODES:
            return text
        return "%s%s\033[0m" % (self.CODES[style], text)


def read_text(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError, OSError):
        return None


def truncate(text, width):
    text = "" if text is None else str(text)
    if width <= 0 or len(text) <= width:
        return text
    return text[: width - 1] + "~" if width > 1 else text[:width]


def human_count(value):
    """Thousands separators keep large object counts readable."""
    return "-" if value is None else "{:,}".format(value)


def human_kb(kb):
    if kb is None:
        return "-"
    size = float(kb)
    for unit in ["K", "M", "G", "T", "P"]:
        if size < 1024 or unit == "P":
            return "%.1f%s" % (size, unit)
        size /= 1024
    return "%.1fP" % size


def resolve_root(path):
    path = os.path.abspath(path)
    if os.path.isdir(os.path.join(path, "sos_commands")):
        return path
    candidates = sorted(
        d for d in glob.glob(os.path.join(path, "sosreport-*"))
        if os.path.isdir(os.path.join(d, "sos_commands")))
    return candidates[0] if len(candidates) == 1 else path


class Report:
    def __init__(self, palette, width):
        self.c = palette
        self.width = width
        self.findings = []

    def section(self, title):
        print()
        print(self.c(title, "bold"))
        print(self.c("-" * min(len(title), self.width), "dim"))

    def line(self, text="", style=None):
        print(self.c(text, style) if style else text)

    def note(self, severity, text, record=True):
        marker = {OK: "[ OK ]", WARN: "[WARN]", CRIT: "[CRIT]", INFO: "[INFO]"}[severity]
        print("%s %s" % (self.c(marker, severity), text))
        if record and severity in (WARN, CRIT):
            self.findings.append((severity, text))

    def missing(self, what):
        self.line("  %s" % self.c("not collected in this sosreport: %s" % what, "dim"))


def match_signature(wchan):
    """Map a (possibly truncated) WCHAN symbol to a known contention point.

    sos truncates WCHAN: `ps -o wchan:20` gives 20 chars, `ps -elfL` about 6.
    A short symbol can match more than one group, so report the ambiguity
    instead of guessing.
    """
    if not wchan or wchan in ("-", "?", ""):
        return None, [], False
    hits = []
    for names, label, explain, severity in SIGNATURES:
        for name in names:
            # Either side may be the truncated one.
            if name.startswith(wchan) or wchan.startswith(name):
                hits.append((label, explain, severity))
                break
    if not hits:
        return None, [], False
    labels = {h[0] for h in hits}
    return hits[0], sorted(labels), len(labels) > 1


def parse_ps_wchan(root):
    """Return (rows, source_name, wchan_width) for the best available ps output.

    Prefers the `wchan:20` capture, which is wide enough to disambiguate.
    """
    procdir = os.path.join(root, "sos_commands", "process")
    wide = glob.glob(os.path.join(procdir, "ps_axo_*wchan*"))
    candidates = []
    if wide:
        candidates.append((wide[0], "wchan20"))
    candidates.append((os.path.join(procdir, "ps_-elfL"), "elfL"))

    for path, kind in candidates:
        text = read_text(path)
        if not text:
            continue
        lines = [l for l in text.splitlines() if l.strip()]
        if not lines:
            continue
        rows = []
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 15:
                continue
            state = parts[1]
            wchan = parts[12]
            if kind == "wchan20":
                cmd = " ".join(parts[20:]) if len(parts) > 20 else ""
            else:
                cmd = " ".join(parts[16:]) if len(parts) > 16 else ""
            rows.append({"state": state, "wchan": wchan, "cmd": cmd})
        if rows:
            width = 20 if kind == "wchan20" else 6
            return rows, os.path.basename(path), width
    return [], None, 0


def short_cmd(cmd):
    """Collapse a command line to something that groups usefully."""
    if not cmd:
        return "?"
    if cmd.startswith("["):
        # kernel thread: [kworker/u513:64+flush-253:23] -> [kworker]
        base = cmd.split("/")[0].split("+")[0].strip("[]")
        return "[%s]" % base
    first = cmd.split()[0]
    return os.path.basename(first)


def report_load(report, root):
    report.section("LOAD vs CPU IDLE")
    cpus = None
    cpuinfo = read_text(os.path.join(root, "proc", "cpuinfo"))
    if cpuinfo:
        cpus = len(re.findall(r"^processor\s*:", cpuinfo, re.M)) or None

    load1 = None
    uptime = read_text(os.path.join(root, "uptime"))
    if uptime:
        match = re.search(r"load average:\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)", uptime)
        if match:
            load1, load5, load15 = (float(g) for g in match.groups())
            report.line("  load average        : %.2f, %.2f, %.2f" % (load1, load5, load15))
        match = re.search(r"up\s+(.*?),\s+\d+\s+user", uptime)
        if match:
            report.line("  uptime              : %s" % match.group(1))
    else:
        report.missing("uptime")

    idle_pct = None
    stat = read_text(os.path.join(root, "proc", "stat"))
    if stat:
        first = stat.splitlines()[0].split()
        if first and first[0] == "cpu" and len(first) >= 8:
            vals = [int(v) for v in first[1:8]]
            total = sum(vals)
            if total:
                idle_pct = (vals[3] + vals[4]) / total * 100
                busy_pct = 100 - idle_pct
                report.line("  CPUs                : %s" % (cpus if cpus else "?"))
                report.line("  idle+iowait (since boot): %.1f%%   busy: %.1f%%"
                            % (idle_pct, busy_pct))
    else:
        report.missing("/proc/stat")

    if load1 is not None and cpus and idle_pct is not None:
        per_cpu = load1 / cpus
        report.line("  load per CPU        : %.2f" % per_cpu)
        if idle_pct >= IDLE_PCT_SUSPICIOUS and per_cpu >= LOAD_PER_CPU_WARN:
            report.note(CRIT, "load is %.0f on %d CPUs while %.0f%% idle - the runqueue is "
                              "full of UNINTERRUPTIBLE tasks, not CPU demand"
                        % (load1, cpus, idle_pct))
        elif idle_pct < IDLE_PCT_SUSPICIOUS:
            report.note(INFO, "CPUs are genuinely busy; this is not a pure blocking stall",
                        record=False)
        else:
            report.note(OK, "load is proportionate to CPU count")
    report.line(report.c("  (idle% is the since-boot average from /proc/stat, not an instant "
                         "sample)", "dim"))


def report_blocked(report, root, top, verbose):
    report.section("BLOCKED TASK PROFILE (D state)")
    rows, source, width = parse_ps_wchan(root)
    if not rows:
        report.missing("ps output with a WCHAN column")
        return None

    report.line(report.c("  source: %s (WCHAN truncated to %d chars)" % (source, width), "dim"))
    blocked = [r for r in rows if r["state"] == "D"]
    total = len(rows)
    report.line("  tasks sampled       : %s" % human_count(total))
    report.line("  in D (uninterruptible): %s" % human_count(len(blocked)))

    if not blocked:
        report.note(OK, "no tasks are blocked in uninterruptible sleep")
        return None

    severity = CRIT if len(blocked) >= DSTATE_CRIT else (
        WARN if len(blocked) >= DSTATE_WARN else INFO)
    report.note(severity, "%d task(s) are stuck in uninterruptible sleep" % len(blocked),
                record=severity != INFO)

    by_wchan = Counter(r["wchan"] for r in blocked)
    cmds_by_wchan = defaultdict(Counter)
    for r in blocked:
        cmds_by_wchan[r["wchan"]][short_cmd(r["cmd"])] += 1

    report.line()
    header = "       %6s  %-22s %-28s %s" % ("COUNT", "WCHAN", "SUBSYSTEM", "TOP COMMAND")
    report.line(report.c(truncate(header, report.width), "dim"))

    ambiguous_seen = False
    hit_labels = Counter()
    for wchan, count in by_wchan.most_common(top):
        hit, labels, ambiguous = match_signature(wchan)
        if hit:
            label, _explain, sev = hit
            if ambiguous:
                label = " | ".join(labels)
                ambiguous_seen = True
            hit_labels[labels[0] if len(labels) == 1 else " | ".join(labels)] += count
        else:
            label, sev = "(unrecognised)", None
        topcmd = cmds_by_wchan[wchan].most_common(1)[0]
        line = "       %6d  %-22s %-28s %s (%d)" % (
            count, truncate(wchan, 22), truncate(label, 28), topcmd[0], topcmd[1])
        report.line(truncate(line, report.width), sev)
    if len(by_wchan) > top:
        report.line(report.c("       ... %d more distinct wchan" % (len(by_wchan) - top), "dim"))

    # Is this systemic, or the threads of one sick process? Sharing a binary is not
    # the same as being one process: 60 `crun exec` instances for 60 different
    # containers is systemic. Distinct full command lines is the honest measure.
    distinct_bin = len({short_cmd(r["cmd"]) for r in blocked})
    distinct_full = len({r["cmd"] for r in blocked if r["cmd"]}) or distinct_bin
    report.line()
    report.line("  distinct binaries        : %d" % distinct_bin)
    report.line("  distinct command lines   : %d" % distinct_full)
    if distinct_full <= 1 and len(blocked) > 1:
        report.note(INFO, "all blocked tasks share one command line - likely the threads of a "
                          "single process; investigate it before blaming the node", record=False)
    elif len(blocked) >= DSTATE_WARN:
        report.note(WARN, "blocked tasks span %d distinct command lines - this is systemic, "
                          "not one sick process" % distinct_full)

    if ambiguous_seen:
        report.note(WARN, "some WCHAN values are too truncated to identify uniquely; "
                          "capture `ps -eo state,wchan:32,comm` on the live node")

    for label, count in hit_labels.most_common():
        for names, lbl, explain, sev in SIGNATURES:
            if lbl == label and sev in (WARN, CRIT):
                report.note(sev, "%d task(s) blocked on %s - %s" % (count, label, explain))
                break

    if verbose:
        report.line()
        report.line("  blocked commands:")
        for cmd, count in Counter(short_cmd(r["cmd"]) for r in blocked).most_common(top):
            report.line("    %6d  %s" % (count, cmd))
    return hit_labels


def parse_vmstat(root):
    text = read_text(os.path.join(root, "proc", "vmstat"))
    if not text:
        return {}
    stats = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            try:
                stats[parts[0]] = int(parts[1])
            except ValueError:
                pass
    return stats


def report_reclaim(report, root):
    report.section("RECLAIM PROFILE")
    vm = parse_vmstat(root)
    if not vm:
        report.missing("/proc/vmstat")
        return False

    kswapd = vm.get("pgscan_kswapd", 0)
    direct = vm.get("pgscan_direct", 0)
    scan_file = vm.get("pgscan_file", 0)
    scan_anon = vm.get("pgscan_anon", 0)
    steal_file = vm.get("pgsteal_file", 0)
    slabs = vm.get("slabs_scanned", 0)
    allocstall = sum(v for k, v in vm.items() if k.startswith("allocstall"))

    report.line("  pgscan_kswapd       : %s" % human_count(kswapd))
    report.line("  pgscan_direct       : %s" % human_count(direct))
    report.line("  pgscan_file         : %s" % human_count(scan_file))
    report.line("  pgscan_anon         : %s" % human_count(scan_anon))
    report.line("  pgsteal_file        : %s" % human_count(steal_file))
    report.line("  slabs_scanned       : %s" % human_count(slabs))
    report.line("  allocstall (total)  : %s" % human_count(allocstall))

    global_reclaim = kswapd + direct
    memcg_only = global_reclaim == 0 and scan_file > 0
    if memcg_only:
        report.note(CRIT, "global reclaim has NEVER run (pgscan_kswapd and pgscan_direct are 0) "
                          "yet %s pages were scanned - all reclaim is per-cgroup"
                    % human_count(scan_file))
        report.line(report.c("       Node-level free memory is therefore irrelevant: individual "
                             "containers are", "dim"))
        report.line(report.c("       reclaiming against their own limits while the node sits "
                             "idle.", "dim"))
    elif global_reclaim:
        report.note(INFO, "global reclaim is active (%s pages scanned)"
                    % human_count(global_reclaim), record=False)
    else:
        report.note(OK, "no significant reclaim activity recorded")

    if slabs > 1_000_000_000:
        report.note(WARN, "%s slab objects scanned - shrinkers are doing heavy work, which "
                          "lengthens every shrinker_rwsem read hold" % human_count(slabs))
    return memcg_only


def report_slab(report, root, top):
    report.section("VFS CACHE / SLAB")
    text = read_text(os.path.join(root, "proc", "slabinfo"))
    if not text:
        report.missing("/proc/slabinfo")
        return None
    rows = []
    for line in text.splitlines():
        if line.startswith("#") or line.startswith("slabinfo"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        try:
            active, objsize = int(parts[1]), int(parts[3])
        except ValueError:
            continue
        rows.append((active * objsize / 1048576.0, parts[0], active))
    if not rows:
        report.missing("parsable slabinfo")
        return None

    header = "       %10s  %-26s %16s" % ("MiB", "CACHE", "OBJECTS")
    report.line(report.c(header, "dim"))
    for mib, name, objs in sorted(rows, reverse=True)[:top]:
        report.line("       %10.1f  %-26s %16s" % (mib, truncate(name, 26), human_count(objs)))

    dentry = next((objs for _m, name, objs in rows if name == "dentry"), None)
    if dentry is not None:
        report.line()
        if dentry >= DENTRY_CRIT:
            report.note(CRIT, "dentry cache holds %s objects - on a large-memory node nothing "
                              "ever reclaims it globally, and every shrinker walk pays for it"
                        % human_count(dentry))
        elif dentry >= DENTRY_WARN:
            report.note(WARN, "dentry cache holds %s objects" % human_count(dentry))
        else:
            report.note(OK, "dentry cache size is unremarkable (%s objects)"
                        % human_count(dentry))
    return dentry


def report_mounts(report, root):
    report.section("MOUNTS / SUPERBLOCKS (shrinker count)")
    text = read_text(os.path.join(root, "sos_commands", "filesys", "mount_-l"))
    if not text:
        text = read_text(os.path.join(root, "proc", "mounts"))
    if not text:
        report.missing("mount output")
        return None
    types = Counter()
    total = 0
    for line in text.splitlines():
        if not line.strip():
            continue
        match = re.search(r"\stype\s+(\S+)\s", line)
        if match:
            types[match.group(1)] += 1
        else:
            parts = line.split()
            if len(parts) >= 3:
                types[parts[2]] += 1
            else:
                continue
        total += 1
    report.line("  total mounts        : %s" % human_count(total))
    report.line()
    header = "       %8s  %s" % ("COUNT", "FSTYPE")
    report.line(report.c(header, "dim"))
    for fstype, count in types.most_common(10):
        report.line("       %8d  %s" % (count, fstype))
    # nsfs entries are bind mounts of namespace files and all share one superblock,
    # so counting them would overstate the shrinker count badly on a container host.
    shared_sb = sum(types[t] for t in ("nsfs",) if t in types)
    est_sb = total - shared_sb
    report.line()
    if shared_sb:
        report.line("  est. superblocks    : ~%s  (total minus %s nsfs bind mounts, which "
                    "share one superblock)" % (human_count(est_sb), human_count(shared_sb)))
    else:
        report.line("  est. superblocks    : ~%s" % human_count(est_sb))
    report.line()
    report.line(report.c("  Each superblock registers a memcg-aware shrinker "
                         "(fs/super.c:391-392),", "dim"))
    report.line(report.c("  so this count is roughly the length of every memcg slab "
                         "reclaim walk.", "dim"))
    if est_sb >= SHRINKER_WARN:
        report.note(WARN, "~%s superblock shrinkers; registering or removing any one takes "
                          "the global shrinker_rwsem for write" % human_count(est_sb))
    else:
        report.note(OK, "superblock count is modest")
    return est_sb


def report_cgroups(report, root):
    report.section("CGROUPS")
    text = read_text(os.path.join(root, "sys", "fs", "cgroup", "cgroup.stat"))
    dying = None
    if text:
        stats = {}
        for line in text.splitlines():
            parts = line.split()
            if len(parts) == 2:
                try:
                    stats[parts[0]] = int(parts[1])
                except ValueError:
                    pass
        live = stats.get("nr_descendants")
        dying = stats.get("nr_dying_subsys_memory", stats.get("nr_dying_descendants"))
        report.line("  live cgroups        : %s" % human_count(live))
        report.line("  dying memcgs        : %s" % human_count(dying))
        if dying and live and dying > live * 0.5:
            report.note(WARN, "%s dying memcgs vs %s live - dying memcgs are still walked by "
                              "expand_shrinker_info() (mm/shrinker.c:136-145)"
                        % (human_count(dying), human_count(live)))
    else:
        report.missing("/sys/fs/cgroup/cgroup.stat")

    text = read_text(os.path.join(root, "proc", "cgroups"))
    if text:
        for line in text.splitlines():
            if line.startswith("memory\t") or re.match(r"^memory\s", line):
                parts = line.split()
                if len(parts) >= 3:
                    report.line("  memory cgroups (/proc/cgroups): %s" % human_count(int(parts[2])))
                break
    return dying


def report_headroom(report, root):
    report.section("MEMORY HEADROOM")
    text = read_text(os.path.join(root, "proc", "zoneinfo"))
    if not text:
        report.missing("/proc/zoneinfo")
        return
    header = "       %-18s %16s %14s %14s" % ("NODE/ZONE", "FREE PAGES", "MIN WMARK", "FREE/MIN")
    report.line(report.c(header, "dim"))
    current = None
    free = wmin = None
    any_tight = False
    for line in text.splitlines():
        match = re.match(r"^Node (\d+), zone\s+(\S+)", line)
        if match:
            if current and free is not None and wmin:
                ratio = free / float(wmin) if wmin else float("inf")
                if free > 1000:
                    style = CRIT if ratio < 2 else (WARN if ratio < 10 else None)
                    if ratio < 10:
                        any_tight = True
                    report.line("       %-18s %16s %14s %13.0fx" % (
                        current, human_count(free), human_count(wmin), ratio), style)
            current = "node%s/%s" % match.groups()
            free = wmin = None
            continue
        match = re.match(r"^\s+pages free\s+(\d+)", line)
        if match:
            free = int(match.group(1))
            continue
        match = re.match(r"^\s+min\s+(\d+)", line)
        if match and wmin is None:
            wmin = int(match.group(1))
    if current and free is not None and wmin and free > 1000:
        ratio = free / float(wmin) if wmin else float("inf")
        if ratio < 10:
            any_tight = True
        report.line("       %-18s %16s %14s %13.0fx" % (
            current, human_count(free), human_count(wmin), ratio))

    if any_tight:
        report.note(WARN, "at least one zone is near its min watermark - genuine memory pressure")
    else:
        report.note(OK, "every zone is far above its min watermark - no global memory pressure, "
                        "so kswapd will not run")


def report_verdict(report, syndromes):
    report.section("VERDICT")
    crits = [f for f in report.findings if f[0] == CRIT]
    warns = [f for f in report.findings if f[0] == WARN]
    if not crits and not warns:
        report.note(OK, "no node-level stall indicators found", record=False)
    else:
        report.line("  %d critical, %d warning finding(s)" % (len(crits), len(warns)))
        for severity, text in crits + warns:
            marker = "[CRIT]" if severity == CRIT else "[WARN]"
            report.line("    %s %s" % (report.c(marker, severity),
                                       truncate(text, report.width - 12)))
    for name, detail in syndromes:
        report.line()
        report.line(report.c("  SYNDROME: %s" % name, "bold"))
        for line in detail:
            report.line("    %s" % truncate(line, report.width - 6))


def detect_syndromes(hit_labels, memcg_only, dentry, mounts):
    """Name the combinations that together mean more than their parts."""
    out = []
    shrinker = hit_labels and hit_labels.get("shrinker_rwsem", 0)
    if shrinker and memcg_only:
        detail = [
            "Tasks are blocked taking the global shrinker_rwsem for write while per-cgroup",
            "reclaim holds it for read. Writers are: new memcg from pod start",
            "(mem_cgroup_css_online, mm/memcontrol.c:5393 -> alloc_shrinker_info,",
            "mm/shrinker.c:40), and superblock create/destroy from container mounts and",
            "exec probes (fs/super.c:391-392 / fs/super.c:481).",
            "",
            "This is why CPU is idle and memory is free: the node is lock-bound, not",
            "resource-bound. Large RAM makes it worse - kswapd never runs, so the dentry",
            "cache is never globally reclaimed.",
            "",
        ]
        observed = []
        if mounts:
            observed.append("superblocks: ~%s" % human_count(mounts))
        if dentry:
            observed.append("dentry objects: %s" % human_count(dentry))
        if observed:
            detail += ["Observed here - " + ", ".join(observed) + "."]
        detail += [
            "",
            "Fix: upstream refcount+RCU lockless slab shrink (~v6.7) removes this lock.",
            "Relief now: cut exec-probe churn, fix restart loops, and raise container",
            "memory limits so cgroups stop reclaiming constantly.",
        ]
        out.append(("shrinker_rwsem contention on a large-memory node", detail))
    if hit_labels and hit_labels.get("netns / RTNL"):
        out.append(("network namespace teardown backlog", [
            "cleanup_net() is a single-threaded workqueue holding pernet_ops_rwsem.",
            "Every pod sandbox create/destroy queues behind it, so pod start stalls",
            "while CPU stays idle. Check for a netdev refcount leak in dmesg",
            "(\"unregister_netdevice: waiting for ... to become free\").",
        ]))
    return out


def main():
    parser = argparse.ArgumentParser(
        description="Explain node slowness that CPU and memory metrics do not.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--path", default=".",
                        help="sosreport root, or a directory holding one (default: .)")
    parser.add_argument("--top", type=int, default=DEFAULT_TOP,
                        help="rows per table (default: %d)" % DEFAULT_TOP)
    parser.add_argument("--width", type=int, default=DEFAULT_WIDTH,
                        help="output width (default: %d)" % DEFAULT_WIDTH)
    parser.add_argument("-v", "--verbose", action="store_true", help="include per-item detail")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    args = parser.parse_args()

    root = resolve_root(args.path)
    if not os.path.isdir(os.path.join(root, "sos_commands")):
        sys.stderr.write("error: %s does not look like a sosreport root (no sos_commands/)\n"
                         % root)
        return 2

    palette = Palette(not args.no_color and sys.stdout.isatty())
    report = Report(palette, args.width)

    hostname = (read_text(os.path.join(root, "hostname")) or "").strip()
    title = "NODE STALL CHECK"
    if hostname:
        title += " - %s" % hostname
    print(palette(title, "bold"))
    print(palette(truncate(root, args.width), "dim"))

    report_load(report, root)
    hit_labels = report_blocked(report, root, args.top, args.verbose)
    memcg_only = report_reclaim(report, root)
    dentry = report_slab(report, root, args.top)
    mounts = report_mounts(report, root)
    report_cgroups(report, root)
    report_headroom(report, root)
    report_verdict(report, detect_syndromes(hit_labels, memcg_only, dentry, mounts))
    print()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        os._exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
