#!/usr/bin/env python3
"""
chk_container.py - Health check of containers in a sosreport.

Reads CRI-O (crictl) and podman data collected by sos and reports:
  * container runtime / kubelet service health
  * sos collection health (crictl calls that timed out => busy runtime)
  * container state, exit reason and exit code summary
  * problem containers (OOMKilled, non-zero exit, stuck in Created)
  * restart hotspots (highest attempt / restartCount)
  * pods that are NotReady
  * resource commitment of running containers vs node capacity
  * container filesystem usage
  * podman containers that are not running

Run from the sosreport root:

    chk_container.py                 # current directory
    chk_container.py --path /path/to/sosreport-foo
    chk_container.py -v --top 30 --namespace openshift-ovn-kubernetes
"""

import argparse
import glob
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

DEFAULT_TOP = 15
DEFAULT_WIDTH = 160

# Restart-count thresholds for a single container instance.
RESTART_WARN = 5
RESTART_CRIT = 20

# Filesystem usage thresholds (percent) for container storage.
FS_WARN = 80
FS_CRIT = 90

# Resident size of the runtime daemons above which we comment (bytes).
CRIO_RSS_WARN = 8 * 1024 ** 3
KUBELET_RSS_WARN = 4 * 1024 ** 3

# memoryLimitInBytes is effectively "unlimited" when unset or close to INT64_MAX.
UNLIMITED_BYTES = 1 << 62

# Exit codes worth explaining in the output.
SIGNAL_EXIT_CODES = {
    125: "container runtime error",
    126: "command cannot be invoked",
    127: "command not found",
    134: "SIGABRT",
    137: "SIGKILL (OOM kill or forced stop)",
    139: "SIGSEGV",
    143: "SIGTERM (graceful stop)",
}

OK, WARN, CRIT, INFO = "ok", "warn", "crit", "info"


class Palette:
    """ANSI colouring that degrades to plain text."""

    CODES = {
        OK: "\033[32m",
        WARN: "\033[33m",
        CRIT: "\033[31m",
        INFO: "\033[36m",
        "bold": "\033[1m",
        "dim": "\033[2m",
    }

    def __init__(self, enabled):
        self.enabled = enabled

    def __call__(self, text, style):
        if not self.enabled or style not in self.CODES:
            return text
        return "%s%s\033[0m" % (self.CODES[style], text)


def human_bytes(value):
    """Render a byte count with a binary unit suffix."""
    if value is None:
        return "-"
    if value <= 0:
        return "0"
    if value >= UNLIMITED_BYTES:
        return "unlimited"
    units = ["B", "K", "M", "G", "T", "P"]
    size = float(value)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return "%.0f%s" % (size, unit) if unit == "B" else "%.1f%s" % (size, unit)
        size /= 1024
    return "%.1fP" % size


def human_delta(seconds):
    """Render a duration in the compact form sos readers expect."""
    if seconds is None:
        return "-"
    seconds = int(seconds)
    if seconds < 0:
        return "-"
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm" % (seconds // 60)
    if seconds < 86400:
        return "%dh%02dm" % (seconds // 3600, (seconds % 3600) // 60)
    return "%dd%02dh" % (seconds // 86400, (seconds % 86400) // 3600)


def parse_rfc3339(text):
    """Parse the RFC3339 timestamps crictl emits (up to 9 fractional digits)."""
    if not text or text.startswith("0001-01-01"):
        return None
    match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?", text)
    if not match:
        return None
    stamp, frac = match.groups()
    try:
        parsed = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    if frac:
        parsed = parsed.replace(microsecond=int(frac[:6].ljust(6, "0")))
    return parsed.replace(tzinfo=timezone.utc)


def read_text(path):
    """Read a sosreport file, tolerating the odd bytes sos collects."""
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError, PermissionError, OSError):
        return None


def short_id(cid):
    """crictl tables print 13-char IDs while inspect files carry the full 64; key on 12."""
    return (cid or "")[:12]


def truncate(text, width):
    text = "" if text is None else str(text)
    if width <= 0 or len(text) <= width:
        return text
    if width <= 1:
        return text[:width]
    return text[: width - 1] + "~"


def resolve_root(path):
    """Accept the sosreport root, or a directory holding exactly one."""
    path = os.path.abspath(path)
    if os.path.isdir(os.path.join(path, "sos_commands")):
        return path
    candidates = sorted(
        d for d in glob.glob(os.path.join(path, "sosreport-*"))
        if os.path.isdir(os.path.join(d, "sos_commands"))
    )
    if len(candidates) == 1:
        return candidates[0]
    return path


class Report:
    """Collects section output and the findings used for the final verdict."""

    def __init__(self, palette, width, now=None):
        self.c = palette
        self.width = width
        self.now = now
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


def parse_service_status(text):
    """Pull the fields we care about out of `systemctl status <unit>` output."""
    if not text:
        return None
    info = {"active": None, "since": None, "uptime": None, "memory": None,
            "tasks": None, "pid": None, "restarts": None}
    match = re.search(r"^\s*Active:\s*(\S+(?:\s*\([^)]*\))?)(?:\s+since\s+(.*?);\s*(.*))?$",
                      text, re.M)
    if match:
        info["active"] = match.group(1).strip()
        info["since"] = (match.group(2) or "").strip() or None
        info["uptime"] = (match.group(3) or "").strip() or None
    match = re.search(r"^\s*Memory:\s*([\d.]+)([KMGT])", text, re.M)
    if match:
        scale = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}
        info["memory"] = int(float(match.group(1)) * scale[match.group(2)])
    match = re.search(r"^\s*Tasks:\s*(\d+)", text, re.M)
    if match:
        info["tasks"] = int(match.group(1))
    match = re.search(r"^\s*Main PID:\s*(\d+)", text, re.M)
    if match:
        info["pid"] = int(match.group(1))
    match = re.search(r"^\s*(?:N-)?Restarts:\s*(\d+)", text, re.M)
    if match:
        info["restarts"] = int(match.group(1))
    return info


def split_from_right(line, trailing):
    """Split a crictl table row whose only multi-word column is CREATED."""
    tokens = line.split()
    if len(tokens) < trailing + 2:
        return None
    head = tokens[0]
    tail = tokens[-trailing:]
    created = " ".join(tokens[1:-trailing])
    return head, created, tail


def parse_crictl_pods(text):
    """POD ID | CREATED | STATE | NAME | NAMESPACE | ATTEMPT | RUNTIME"""
    pods = []
    if not text:
        return pods
    for line in text.splitlines():
        if not line.strip() or line.startswith("POD ID") or line.startswith(("E1", "W1", "time=")):
            continue
        parsed = split_from_right(line, 5)
        if not parsed:
            continue
        pod_id, created, tail = parsed
        state, name, namespace, attempt, runtime = tail
        pods.append({"id": pod_id, "created": created, "state": state, "name": name,
                     "namespace": namespace, "attempt": attempt, "runtime": runtime})
    return pods


def parse_crictl_ps(text):
    """CONTAINER | IMAGE | CREATED | STATE | NAME | ATTEMPT | POD ID | POD | NAMESPACE"""
    rows = {}
    if not text:
        return rows
    for line in text.splitlines():
        if not line.strip() or line.startswith("CONTAINER") or line.startswith(("E1", "W1", "time=")):
            continue
        parsed = split_from_right(line, 6)
        if not parsed:
            continue
        cid, rest, tail = parsed
        state, name, attempt, pod_id, pod, namespace = tail
        image = rest.split()[0] if rest.split() else ""
        created = " ".join(rest.split()[1:])
        try:
            attempt_n = int(attempt)
        except ValueError:
            attempt_n = 0
        rows[cid] = {"id": cid, "image": image, "created": created, "state": state,
                     "name": name, "attempt": attempt_n, "pod_id": pod_id,
                     "pod": pod, "namespace": namespace}
    return rows


def load_inspects(root):
    """Load every crictl_inspect_* file; separate the ones crictl failed to produce."""
    containers, failed = [], []
    pattern = os.path.join(root, "sos_commands", "crio", "containers", "crictl_inspect_*")
    for path in sorted(glob.glob(pattern)):
        cid = os.path.basename(path)[len("crictl_inspect_"):]
        raw = read_text(path)
        if raw is None:
            failed.append({"id": cid, "error": "file unreadable"})
            continue
        try:
            data = json.loads(raw)
        except ValueError:
            failed.append({"id": cid, "error": summarise_crictl_error(raw)})
            continue
        parsed = normalise_inspect(cid, data)
        if parsed:
            containers.append(parsed)
        else:
            failed.append({"id": cid, "error": "unexpected JSON layout"})
    return containers, failed


def summarise_crictl_error(raw):
    """Condense a crictl error blob into one line."""
    match = re.search(r'err="([^"]+)"', raw)
    if match:
        return match.group(1)
    match = re.search(r'msg="([^"]+)"', raw)
    if match:
        return match.group(1)
    return raw.strip().splitlines()[0][:120] if raw.strip() else "empty file"


def normalise_inspect(cid, data):
    """Flatten the fields of a crictl inspect into one dict."""
    status = data.get("status")
    if not isinstance(status, dict):
        return None
    labels = status.get("labels") or {}
    annotations = status.get("annotations") or {}
    metadata = status.get("metadata") or {}
    linux = ((status.get("resources") or {}).get("linux")) or {}
    info = data.get("info") or {}

    try:
        restarts = int(annotations.get("io.kubernetes.container.restartCount", ""))
    except ValueError:
        restarts = None
    attempt = metadata.get("attempt")
    attempt = attempt if isinstance(attempt, int) else 0
    if restarts is None:
        restarts = attempt

    started = parse_rfc3339(status.get("startedAt"))
    finished = parse_rfc3339(status.get("finishedAt"))
    created = parse_rfc3339(status.get("createdAt"))

    def as_int(value):
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    return {
        "id": cid,
        "name": metadata.get("name") or labels.get("io.kubernetes.container.name") or "?",
        "pod": labels.get("io.kubernetes.pod.name") or "?",
        "namespace": labels.get("io.kubernetes.pod.namespace") or "?",
        "state": (status.get("state") or "").replace("CONTAINER_", "") or "?",
        "reason": status.get("reason") or "",
        "message": status.get("message") or "",
        "exit_code": status.get("exitCode"),
        "restarts": restarts,
        "attempt": attempt,
        "created_at": created,
        "started_at": started,
        "finished_at": finished,
        "image": status.get("image", {}).get("image") if isinstance(status.get("image"), dict) else None,
        "pid": info.get("pid"),
        "privileged": bool(info.get("privileged")),
        "mem_limit": as_int(linux.get("memoryLimitInBytes")),
        "cpu_quota": as_int(linux.get("cpuQuota")),
        "cpu_period": as_int(linux.get("cpuPeriod")),
        "cpu_shares": as_int(linux.get("cpuShares")),
        "oom_score_adj": as_int(linux.get("oomScoreAdj")),
    }


def collection_time(root):
    """When sos ran, used as "now" for container age arithmetic."""
    text = read_text(os.path.join(root, "sos_commands", "date", "date_--utc"))
    if not text:
        text = read_text(os.path.join(root, "sos_commands", "date", "date"))
    if text:
        # e.g. "Fri Nov 27 12:35:34 UTC 2026"
        match = re.search(r"\w{3}\s+(\w{3})\s+(\d+)\s+(\d{2}:\d{2}:\d{2})\s+\S+\s+(\d{4})", text)
        if match:
            month, day, clock, year = match.groups()
            try:
                return datetime.strptime("%s %s %s %s" % (month, day, year, clock),
                                         "%b %d %Y %H:%M:%S").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    text = read_text(os.path.join(root, "date"))
    if text:
        match = re.search(r"Universal time:\s*\w{3}\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})",
                          text)
        if match:
            try:
                return datetime.strptime("%s %s" % match.groups(),
                                         "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    return None


def node_capacity(root):
    """Node CPU count and MemTotal, used for the commitment section."""
    cpus = None
    cpuinfo = read_text(os.path.join(root, "proc", "cpuinfo"))
    if cpuinfo:
        count = len(re.findall(r"^processor\s*:", cpuinfo, re.M))
        cpus = count or None
    mem_total = None
    meminfo = read_text(os.path.join(root, "proc", "meminfo"))
    if meminfo:
        match = re.search(r"^MemTotal:\s+(\d+) kB", meminfo, re.M)
        if match:
            mem_total = int(match.group(1)) * 1024
    return cpus, mem_total


# Read-only or in-memory sources whose "100% full" carries no capacity meaning.
# On RHCOS / is a composefs image of the ostree deployment and is always 100%.
PSEUDO_FS = {"composefs", "overlay", "tmpfs", "devtmpfs", "shm", "none", "udev", "squashfs"}


def container_filesystems(root):
    """Filesystem usage for the mounts that back container storage and logs."""
    text = read_text(os.path.join(root, "sos_commands", "filesys", "df_-al_-x_autofs"))
    if not text:
        return []

    interesting = ("/var/lib/containers", "/var/lib/kubelet", "/var/log", "/var", "/sysroot", "/")
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 6 or parts[0] == "Filesystem":
            continue
        mount, pct_field = parts[-1], parts[-2]
        if not pct_field.endswith("%") or mount not in interesting:
            continue
        if parts[0] in PSEUDO_FS or parts[0].startswith("/dev/loop"):
            continue
        try:
            pct = int(pct_field.rstrip("%"))
            # df without -h reports 1K blocks.
            size, used, avail = (int(parts[-5]) * 1024, int(parts[-4]) * 1024,
                                 int(parts[-3]) * 1024)
        except ValueError:
            continue
        rows.append({"filesystem": parts[0], "mount": mount, "pct": pct,
                     "size": size, "used": used, "avail": avail})
    # Keep one row per mount point, deepest paths first.
    seen, unique = set(), []
    for row in sorted(rows, key=lambda r: -len(r["mount"])):
        if row["mount"] in seen:
            continue
        seen.add(row["mount"])
        unique.append(row)
    return unique


def parse_podman_ps(text):
    """podman ps -a: STATUS is the column that matters for health."""
    rows = []
    if not text:
        return rows
    lines = [l for l in text.splitlines() if l.strip()]
    if not lines or not lines[0].startswith("CONTAINER ID"):
        return rows
    header = lines[0]
    # podman pads columns, so slice on header offsets.
    cols = ["CONTAINER ID", "IMAGE", "COMMAND", "CREATED", "STATUS", "PORTS", "NAMES"]
    bounds = []
    for col in cols:
        idx = header.find(col)
        bounds.append(idx if idx >= 0 else None)
    for line in lines[1:]:
        values = []
        for i, start in enumerate(bounds):
            if start is None:
                values.append("")
                continue
            nxt = next((b for b in bounds[i + 1:] if b is not None), None)
            values.append(line[start:nxt].strip() if nxt else line[start:].strip())
        rows.append(dict(zip(["id", "image", "command", "created", "status", "ports", "name"],
                             values)))
    return rows


def report_services(report, root, verbose):
    report.section("RUNTIME SERVICES")
    units = [
        ("crio", os.path.join(root, "sos_commands", "crio", "systemctl_status_crio"), CRIO_RSS_WARN),
        ("kubelet", os.path.join(root, "sos_commands", "openshift", "systemctl_status_kubelet"),
         KUBELET_RSS_WARN),
    ]
    found_any = False
    for name, path, rss_warn in units:
        text = read_text(path)
        if text is None and name == "kubelet":
            text = read_text(os.path.join(root, "sos_commands", "kubernetes",
                                          "systemctl_status_kubelet"))
        if text is None:
            report.missing("systemctl status %s" % name)
            continue
        found_any = True
        info = parse_service_status(text) or {}
        active = info.get("active") or "unknown"
        severity = OK if active.startswith("active (running)") else CRIT
        detail = "%-8s %s" % (name, active)
        if info.get("uptime"):
            detail += "  (up %s)" % re.sub(r"\s*ago$", "", info["uptime"])
        if info.get("pid"):
            detail += "  PID %d" % info["pid"]
        report.note(severity, detail)
        extras = []
        if info.get("memory"):
            extras.append("RSS %s" % human_bytes(info["memory"]))
        if info.get("tasks"):
            extras.append("tasks %d" % info["tasks"])
        if extras or verbose:
            report.line("       %s" % ", ".join(extras) if extras else "")
        if info.get("memory") and info["memory"] >= rss_warn:
            report.note(WARN, "%s resident size is %s - unusually large for the daemon"
                        % (name, human_bytes(info["memory"])))
        if info.get("restarts"):
            report.note(WARN, "%s has restarted %d time(s) per systemd"
                        % (name, info["restarts"]))
    if not found_any:
        report.note(INFO, "no container runtime service status collected", record=False)

    version = read_text(os.path.join(root, "sos_commands", "crio", "crictl_version"))
    if version:
        compact = " ".join(l.strip() for l in version.splitlines() if l.strip())
        report.line()
        report.line("  runtime: %s" % report.c(truncate(compact, report.width - 11), "dim"))


def report_collection_health(report, root, failed_inspects, verbose):
    report.section("COLLECTION HEALTH")
    probes = {
        "crictl_stats": os.path.join(root, "sos_commands", "crio", "crictl_stats"),
        "crictl_ps": os.path.join(root, "sos_commands", "crio", "crictl_ps"),
        "crictl_pods": os.path.join(root, "sos_commands", "crio", "crictl_pods"),
        "crictl_info": os.path.join(root, "sos_commands", "crio", "crictl_info"),
    }
    degraded = []
    present = 0
    for label, path in probes.items():
        text = read_text(path)
        if text is None:
            report.missing(label)
            continue
        present += 1
        if re.search(r'level=fatal|DeadlineExceeded|connection refused|context deadline exceeded',
                     text):
            degraded.append((label, summarise_crictl_error(text)))
    for label, err in degraded:
        report.note(CRIT, "%s failed during collection: %s" % (label, truncate(err, 100)))

    if failed_inspects:
        reasons = Counter(summarise_crictl_error_key(f["error"]) for f in failed_inspects)
        report.note(WARN, "%d of the collected container inspects are unusable"
                    % len(failed_inspects))
        for reason, count in reasons.most_common():
            report.line("       %4d  %s" % (count, truncate(reason, report.width - 13)))
        if verbose:
            for item in failed_inspects:
                report.line("       %s  %s" % (item["id"][:12],
                                               truncate(item["error"], report.width - 20)))

    if degraded or failed_inspects:
        report.line()
        report.line(report.c("       crictl timeouts mean the CRI-O gRPC endpoint was not keeping "
                             "up at collection time;", "dim"))
        report.line(report.c("       the container list below may be incomplete.", "dim"))
    elif present:
        report.note(OK, "all crictl collections completed")
    else:
        report.note(INFO, "no crictl data in this sosreport", record=False)


def summarise_crictl_error_key(err):
    """Group inspect failures by their distinguishing clause."""
    for needle in ("DeadlineExceeded", "NotFound", "Unavailable", "Unknown"):
        if needle in err:
            return "rpc %s" % needle
    return truncate(err, 80)


def report_state_summary(report, containers):
    report.section("CONTAINER STATE SUMMARY")
    if not containers:
        report.note(INFO, "no container inspect data to summarise", record=False)
        return
    states = Counter(c["state"] for c in containers)
    report.line("  total containers: %d" % len(containers))
    order = ["RUNNING", "CREATED", "EXITED", "UNKNOWN"]
    for state in order + sorted(set(states) - set(order)):
        if state not in states:
            continue
        style = {"RUNNING": OK, "CREATED": WARN, "EXITED": INFO}.get(state, WARN)
        report.line("    %-10s %5d" % (state, states[state]), style)

    reasons = Counter(c["reason"] for c in containers if c["reason"])
    if reasons:
        report.line()
        report.line("  termination reasons:")
        for reason, count in reasons.most_common():
            style = CRIT if reason == "OOMKilled" else (WARN if reason == "Error" else INFO)
            report.line("    %-12s %5d" % (reason, count), style)

    codes = Counter(c["exit_code"] for c in containers
                    if c["state"] == "EXITED" and c["exit_code"] is not None)
    if codes:
        report.line()
        report.line("  exit codes (exited containers):")
        for code, count in sorted(codes.items(), key=lambda kv: (-kv[1], kv[0])):
            hint = SIGNAL_EXIT_CODES.get(code, "")
            style = OK if code == 0 else (INFO if code == 143 else WARN)
            text = "    %-5s %5d" % (code, count)
            if hint:
                text += "   %s" % hint
            report.line(text, style)


def report_problems(report, containers, top, show_all, width):
    report.section("PROBLEM CONTAINERS")
    if not containers:
        report.note(INFO, "no container inspect data to examine", record=False)
        return

    oom = [c for c in containers if c["reason"] == "OOMKilled"]
    errored = [c for c in containers
               if c["state"] == "EXITED" and c["reason"] != "OOMKilled"
               and c["exit_code"] not in (0, None)]
    stuck = [c for c in containers if c["state"] == "CREATED"]

    if oom:
        report.note(CRIT, "%d container(s) were OOM killed" % len(oom))
        print_container_table(report, sorted(oom, key=lambda c: -(c["restarts"] or 0)),
                              top, show_all, width, show_limit=True)
    if errored:
        report.note(WARN, "%d container(s) exited with a non-zero status" % len(errored))
        print_container_table(report, sorted(errored, key=lambda c: -(c["restarts"] or 0)),
                              top, show_all, width, show_limit=False)
    if stuck:
        report.note(WARN, "%d container(s) are in CREATED state and never started" % len(stuck))
        print_container_table(report, stuck, top, show_all, width, show_limit=False)
    if not (oom or errored or stuck):
        report.note(OK, "no OOM kills, failed exits or stuck containers found")


def print_container_table(report, rows, top, show_all, width, show_limit):
    if not rows:
        return
    shown = rows if show_all else rows[:top]
    name_w = 28
    pod_w = 34
    ns_w = 24
    header = "       %-12s %-*s %-*s %-*s %5s %5s %9s" % (
        "ID", name_w, "CONTAINER", pod_w, "POD", ns_w, "NAMESPACE", "EXIT", "RST", "FINISHED")
    if show_limit:
        header += " %10s" % "MEMLIMIT"
    report.line(report.c(truncate(header, width), "dim"))
    now = report.now or max((c["finished_at"] for c in rows if c["finished_at"]), default=None)
    for c in shown:
        age = "-"
        if c["finished_at"] and now:
            age = human_delta((now - c["finished_at"]).total_seconds()) + " ago"
        restarts = c["restarts"] if c["restarts"] is not None else "-"
        line = "       %-12s %-*s %-*s %-*s %5s %5s %9s" % (
            c["id"][:12],
            name_w, truncate(c["name"], name_w),
            pod_w, truncate(c["pod"], pod_w),
            ns_w, truncate(c["namespace"], ns_w),
            c["exit_code"] if c["exit_code"] is not None else "-",
            restarts, age)
        if show_limit:
            line += " %10s" % human_bytes(c["mem_limit"])
        style = CRIT if c["reason"] == "OOMKilled" else None
        report.line(truncate(line, width), style)
        if c["message"]:
            report.line(report.c(truncate("              %s" % c["message"].strip().replace("\n", " "),
                                          width), "dim"))
    if not show_all and len(rows) > top:
        report.line(report.c("       ... %d more (use --all)" % (len(rows) - top), "dim"))


def report_restarts(report, containers, ps_rows, top, show_all, width):
    report.section("RESTART HOTSPOTS")
    pool = {}
    for c in containers:
        pool[short_id(c["id"])] = {
            "id": c["id"], "name": c["name"], "pod": c["pod"],
            "namespace": c["namespace"], "state": c["state"],
            "restarts": max(c["restarts"] or 0, c["attempt"] or 0),
            "started_at": c["started_at"]}
    # Containers whose inspect failed still appear in `crictl ps -a`. That table prints
    # truncated IDs, so both sides have to be keyed on the same short form.
    for cid, row in ps_rows.items():
        key = short_id(cid)
        if key in pool:
            continue
        pool[key] = {"id": cid, "name": row["name"], "pod": row["pod"],
                     "namespace": row["namespace"], "state": row["state"].upper(),
                     "restarts": row["attempt"], "started_at": None}

    if not pool:
        report.note(INFO, "no container data to rank", record=False)
        return

    ranked = sorted((c for c in pool.values() if c["restarts"] > 0),
                    key=lambda c: -c["restarts"])
    if not ranked:
        report.note(OK, "no container has restarted on this node")
        return

    crit = [c for c in ranked if c["restarts"] >= RESTART_CRIT]
    warn = [c for c in ranked if RESTART_WARN <= c["restarts"] < RESTART_CRIT]
    if crit:
        report.note(CRIT, "%d container(s) restarted >= %d times" % (len(crit), RESTART_CRIT))
    if warn:
        report.note(WARN, "%d container(s) restarted >= %d times" % (len(warn), RESTART_WARN))
    if not crit and not warn:
        report.note(OK, "restart counts are all below %d" % RESTART_WARN)

    shown = ranked if show_all else ranked[:top]
    header = "       %6s  %-12s %-28s %-34s %-24s %-8s" % (
        "RST", "ID", "CONTAINER", "POD", "NAMESPACE", "STATE")
    report.line(report.c(truncate(header, width), "dim"))
    for c in shown:
        style = CRIT if c["restarts"] >= RESTART_CRIT else (
            WARN if c["restarts"] >= RESTART_WARN else None)
        line = "       %6d  %-12s %-28s %-34s %-24s %-8s" % (
            c["restarts"], c["id"][:12], truncate(c["name"], 28), truncate(c["pod"], 34),
            truncate(c["namespace"], 24), c["state"])
        report.line(truncate(line, width), style)
    if not show_all and len(ranked) > top:
        report.line(report.c("       ... %d more (use --all)" % (len(ranked) - top), "dim"))

    by_ns = Counter()
    for c in ranked:
        by_ns[c["namespace"]] += c["restarts"]
    if len(by_ns) > 1:
        report.line()
        report.line("  restarts by namespace (top 5):")
        for ns, total in by_ns.most_common(5):
            report.line("    %-40s %6d" % (truncate(ns, 40), total))


def report_pods(report, root, top, show_all, width):
    report.section("POD HEALTH")
    text = read_text(os.path.join(root, "sos_commands", "crio", "crictl_pods"))
    if text is None:
        report.missing("crictl pods")
        return
    pods = parse_crictl_pods(text)
    if not pods:
        report.note(INFO, "no pods listed", record=False)
        return
    states = Counter(p["state"] for p in pods)
    report.line("  total pod sandboxes: %d" % len(pods))
    for state, count in states.most_common():
        style = OK if state == "Ready" else WARN
        report.line("    %-10s %5d" % (state, count), style)

    not_ready = [p for p in pods if p["state"] != "Ready"]
    if not not_ready:
        report.note(OK, "all pod sandboxes are Ready")
        return
    report.note(WARN, "%d pod sandbox(es) are not Ready" % len(not_ready))
    shown = not_ready if show_all else not_ready[:top]
    header = "       %-12s %-50s %-28s %-10s %s" % ("POD ID", "POD", "NAMESPACE", "STATE",
                                                    "CREATED")
    report.line(report.c(truncate(header, width), "dim"))
    for p in shown:
        line = "       %-12s %-50s %-28s %-10s %s" % (
            p["id"][:12], truncate(p["name"], 50), truncate(p["namespace"], 28),
            p["state"], p["created"])
        report.line(truncate(line, width), WARN)
    if not show_all and len(not_ready) > top:
        report.line(report.c("       ... %d more (use --all)" % (len(not_ready) - top), "dim"))


def report_resources(report, root, containers, width):
    report.section("RESOURCE COMMITMENT (running containers)")
    running = [c for c in containers if c["state"] == "RUNNING"]
    if not running:
        report.note(INFO, "no running containers to account for", record=False)
        return
    cpus, mem_total = node_capacity(root)

    cpu_committed = 0.0
    no_cpu_limit = 0
    mem_committed = 0
    no_mem_limit = 0
    for c in running:
        quota, period = c["cpu_quota"], c["cpu_period"] or 100000
        if quota and quota > 0:
            cpu_committed += quota / float(period)
        else:
            no_cpu_limit += 1
        limit = c["mem_limit"]
        if limit and 0 < limit < UNLIMITED_BYTES:
            mem_committed += limit
        else:
            no_mem_limit += 1

    report.line("  running containers      : %d" % len(running))
    if cpus:
        pct = cpu_committed / cpus * 100
        report.line("  node CPUs               : %d" % cpus)
        report.line("  CPU limits committed    : %.1f cores (%.0f%% of node)" % (cpu_committed, pct))
        if pct > 100:
            report.note(INFO, "CPU *limits* sum to %.0f%% of node capacity. This is normal and "
                              "is not itself a problem - limits are not reservations. Only act "
                              "on it if cpu.stat shows real throttling." % pct, record=False)
    else:
        report.line("  CPU limits committed    : %.1f cores" % cpu_committed)
    report.line("  containers w/o CPU limit: %d" % no_cpu_limit)

    if mem_total:
        pct = mem_committed / float(mem_total) * 100
        report.line("  node MemTotal           : %s" % human_bytes(mem_total))
        report.line("  memory limits committed : %s (%.0f%% of MemTotal)"
                    % (human_bytes(mem_committed), pct))
        if pct > 100:
            report.note(CRIT, "memory limits sum to %.0f%% of node memory - an OOM kill storm is "
                              "possible if the workloads use their limits" % pct)
        elif pct > 80:
            report.note(WARN, "memory limits sum to %.0f%% of node memory" % pct)
    else:
        report.line("  memory limits committed : %s" % human_bytes(mem_committed))
    report.line("  containers w/o mem limit: %d" % no_mem_limit)
    if no_mem_limit:
        # Only a real OOM risk if the node itself is short of memory. On a large node
        # the opposite problem is more likely: containers that DO have tight limits sit
        # in constant memcg reclaim while the node stays idle.
        if mem_total and mem_committed > mem_total * 0.8:
            report.note(WARN, "%d running container(s) have no memory limit, and committed "
                              "limits already reach %.0f%% of node memory - global OOM is "
                              "plausible" % (no_mem_limit, mem_committed / float(mem_total) * 100))
        else:
            report.note(INFO, "%d running container(s) have no memory limit (BestEffort/"
                              "Burstable). With %s free on the node this is not an OOM risk "
                              "today; note that tightly-limited containers, not these, are what "
                              "drive per-cgroup reclaim."
                        % (no_mem_limit, human_bytes((mem_total or 0) - mem_committed)),
                        record=False)

    privileged = [c for c in running if c["privileged"]]
    if privileged:
        report.line("  privileged containers   : %d" % len(privileged))


def report_storage(report, root):
    report.section("CONTAINER STORAGE")
    rows = container_filesystems(root)
    if not rows:
        report.missing("df output")
        return
    header = "       %-28s %-22s %6s %6s %6s %5s" % ("MOUNT", "FILESYSTEM", "SIZE", "USED",
                                                     "AVAIL", "USE%")
    report.line(report.c(header, "dim"))
    for row in sorted(rows, key=lambda r: -r["pct"]):
        style = CRIT if row["pct"] >= FS_CRIT else (WARN if row["pct"] >= FS_WARN else None)
        report.line("       %-28s %-22s %6s %6s %6s %4d%%" % (
            truncate(row["mount"], 28), truncate(row["filesystem"], 22),
            human_bytes(row["size"]), human_bytes(row["used"]),
            human_bytes(row["avail"]), row["pct"]), style)
    for row in rows:
        if row["pct"] >= FS_CRIT:
            report.note(CRIT, "%s is %d%% full - image pulls and container writes will fail"
                        % (row["mount"], row["pct"]))
        elif row["pct"] >= FS_WARN:
            report.note(WARN, "%s is %d%% full" % (row["mount"], row["pct"]))


def report_podman(report, root, width):
    path = os.path.join(root, "sos_commands", "podman", "podman_ps_-a")
    text = read_text(path)
    if text is None:
        return
    report.section("PODMAN CONTAINERS")
    rows = parse_podman_ps(text)
    if not rows:
        report.note(OK, "no podman containers on this host")
        return
    header = "       %-12s %-24s %-22s %-40s" % ("ID", "NAME", "STATUS", "IMAGE")
    report.line(report.c(truncate(header, width), "dim"))
    unhealthy = []
    for row in rows:
        status = row["status"]
        healthy = status.startswith("Up")
        if "unhealthy" in status.lower():
            healthy = False
        if not healthy:
            unhealthy.append(row)
        style = None if healthy else WARN
        report.line(truncate("       %-12s %-24s %-22s %-40s" % (
            row["id"][:12], truncate(row["name"], 24), truncate(status, 22),
            truncate(row["image"], 40)), width), style)
    if unhealthy:
        report.note(WARN, "%d podman container(s) are not running" % len(unhealthy))
    else:
        report.note(OK, "all podman containers are up")


def report_verdict(report):
    report.section("VERDICT")
    crits = [f for f in report.findings if f[0] == CRIT]
    warns = [f for f in report.findings if f[0] == WARN]
    if not crits and not warns:
        report.note(OK, "no container health problems found", record=False)
        return
    report.line("  %d critical, %d warning finding(s)" % (len(crits), len(warns)))
    for severity, text in crits + warns:
        marker = "[CRIT]" if severity == CRIT else "[WARN]"
        report.line("    %s %s" % (report.c(marker, severity),
                                   truncate(text, report.width - 12)))


def filter_namespace(containers, namespace):
    if not namespace:
        return containers
    return [c for c in containers if c["namespace"] == namespace]


def main():
    parser = argparse.ArgumentParser(
        description="Health check of containers in a sosreport (CRI-O and podman).",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--path", default=".",
                        help="sosreport root, or a directory holding one (default: .)")
    parser.add_argument("--top", type=int, default=DEFAULT_TOP,
                        help="rows per table (default: %d)" % DEFAULT_TOP)
    parser.add_argument("--all", action="store_true", dest="show_all",
                        help="show every row instead of the top N")
    parser.add_argument("-n", "--namespace",
                        help="restrict container analysis to one namespace")
    parser.add_argument("--width", type=int, default=DEFAULT_WIDTH,
                        help="output width (default: %d)" % DEFAULT_WIDTH)
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="include per-item detail")
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    args = parser.parse_args()

    root = resolve_root(args.path)
    if not os.path.isdir(os.path.join(root, "sos_commands")):
        sys.stderr.write("error: %s does not look like a sosreport root "
                         "(no sos_commands/)\n" % root)
        return 2

    palette = Palette(not args.no_color and sys.stdout.isatty())
    now = collection_time(root)
    report = Report(palette, args.width, now=now)

    hostname = (read_text(os.path.join(root, "hostname")) or "").strip()
    title = "CONTAINER HEALTH CHECK"
    if hostname:
        title += " - %s" % hostname
    if now:
        title += "  (collected %s UTC)" % now.strftime("%Y-%m-%d %H:%M:%S")
    print(palette(title, "bold"))
    print(palette(truncate(root, args.width), "dim"))

    containers, failed_inspects = load_inspects(root)
    ps_rows = parse_crictl_ps(read_text(os.path.join(root, "sos_commands", "crio",
                                                     "crictl_ps_-a")))
    if not containers and ps_rows:
        print(palette("note: no usable crictl inspect files; falling back to `crictl ps -a`",
                      "dim"))

    scoped = filter_namespace(containers, args.namespace)
    if args.namespace:
        ps_rows = {k: v for k, v in ps_rows.items() if v["namespace"] == args.namespace}
        print(palette("filtered to namespace: %s (%d containers)"
                      % (args.namespace, len(scoped)), "dim"))

    report_services(report, root, args.verbose)
    report_collection_health(report, root, failed_inspects, args.verbose)
    report_state_summary(report, scoped)
    report_problems(report, scoped, args.top, args.show_all, args.width)
    report_restarts(report, scoped, ps_rows, args.top, args.show_all, args.width)
    if not args.namespace:
        report_pods(report, root, args.top, args.show_all, args.width)
    report_resources(report, root, scoped, args.width)
    if not args.namespace:
        report_storage(report, root)
        report_podman(report, root, args.width)
    report_verdict(report)
    print()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        os._exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
