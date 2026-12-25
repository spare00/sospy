#!/usr/bin/env python3

import argparse
import os
import re
import sys


HEAP_RE = re.compile(r"^-Xm([sx])([0-9]+)([kKmMgG]?)$")
JAVA_RE = re.compile(r"^(java|java\.bin)$", re.IGNORECASE)
UNIT_SCALES = {"K": 1024, "M": 1, "G": 1 / 1024}


def to_mb(flag):
    match = HEAP_RE.match(flag)
    if not match:
        return 0

    value = int(match.group(2))
    unit = match.group(3).lower()
    if unit == "":
        return value / (1024 * 1024)
    if unit == "k":
        return value / 1024
    if unit == "g":
        return value * 1024
    return value


def kb_to_mb(raw_value):
    try:
        return int(raw_value) / 1024.0
    except ValueError:
        return 0.0


def is_java_process(command_fields):
    if not command_fields:
        return False
    executable = os.path.basename(command_fields[0])
    return bool(JAVA_RE.match(executable))


def parse_stream(lines, unit_scale=1):
    rows = []
    java_process_count = 0
    java_without_xmx_count = 0
    total_rss_mb = 0.0
    total_vsz_mb = 0.0
    total_xms_mb = 0
    total_xmx_mb = 0

    for line_number, raw_line in enumerate(lines):
        if line_number == 0:
            continue

        line = raw_line.rstrip("\n")
        if not line.strip():
            continue

        fields = line.split()
        if len(fields) < 11:
            continue

        command_fields = fields[10:]
        if not is_java_process(command_fields):
            continue

        java_process_count += 1

        rss_mb = kb_to_mb(fields[5])
        vsz_mb = kb_to_mb(fields[4])
        total_rss_mb += rss_mb
        total_vsz_mb += vsz_mb

        xms_all = []
        xmx_all = []
        for field in command_fields:
            match = HEAP_RE.match(field)
            if not match:
                continue

            kind = match.group(1)
            if kind == "s":
                xms_all.append(field)
            else:
                xmx_all.append(field)

        xms_last = xms_all[-1] if xms_all else ""
        xmx_last = xmx_all[-1] if xmx_all else ""

        if xms_last:
            total_xms_mb += to_mb(xms_last)

        if xmx_last:
            total_xmx_mb += to_mb(xmx_last)
        else:
            java_without_xmx_count += 1

        rows.append(
            (
                fields[0],
                fields[1],
                fields[2],
                fields[3],
                fields[4],
                fields[5],
                fields[8],
                fields[9],
                f"{rss_mb * unit_scale:.1f}",
                f"{vsz_mb * unit_scale:.1f}",
                command_fields[0],
                ",".join(xms_all) if xms_all else "-",
                ",".join(xmx_all) if xmx_all else "-",
            )
        )

    return (
        rows,
        java_process_count,
        java_without_xmx_count,
        total_rss_mb,
        total_vsz_mb,
        total_xms_mb,
        total_xmx_mb,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Report Java process memory and heap settings from ps aux output."
    )
    parser.add_argument(
        "file", nargs="?", default="-", help="ps aux output file (default: stdin; use - for stdin)"
    )
    units = parser.add_mutually_exclusive_group()
    units.add_argument("-K", dest="unit", action="store_const", const="K", help="Display memory in KB")
    units.add_argument("-M", dest="unit", action="store_const", const="M", help="Display memory in MB (default)")
    units.add_argument("-G", dest="unit", action="store_const", const="G", help="Display memory in GB")
    parser.set_defaults(unit="M")
    args = parser.parse_args()
    unit_label = f"{args.unit}B"
    unit_scale = UNIT_SCALES[args.unit]

    if args.file != "-":
        with open(args.file, "r", encoding="utf-8") as handle:
            result = parse_stream(handle, unit_scale)
    else:
        result = parse_stream(sys.stdin, unit_scale)

    (
        rows,
        java_process_count,
        java_without_xmx_count,
        total_rss_mb,
        total_vsz_mb,
        total_xms_mb,
        total_xmx_mb,
    ) = result

    use_color = (
        sys.stdout.isatty()
        and "NO_COLOR" not in os.environ
        and os.environ.get("TERM") != "dumb"
    )

    def color(value, code):
        return f"\033[{code}m{value}\033[0m" if use_color and code else value

    columns = (
        ("USER", 8, ""),
        ("PID", 7, "1"),
        ("%CPU", 5, ""),
        ("%MEM", 5, ""),
        ("VSZ", 10, ""),
        ("RSS", 10, ""),
        ("START", 6, ""),
        ("TIME", 10, ""),
        (f"RSS_{unit_label}", 9, "36"),
        (f"VSZ_{unit_label}", 9, ""),
        ("COMMAND", 24, ""),
        ("Xms", 24, ""),
        ("Xmx", 24, "32"),
    )
    header = " ".join(f"{label:<{width}}" for label, width, _ in columns)
    print(color(header, "1;36"))

    for row in rows:
        cells = []
        for (label, width, code), value in zip(columns, row):
            if label == "Xmx" and value == "-":
                code = "1;33"
            cells.append(color(f"{value:<{width}}", code))
        print(" ".join(cells))

    print()
    print(f"Java process count: {color(str(java_process_count), '1')}")
    unset_code = "1;33" if java_without_xmx_count else "1"
    print(
        f"Java processes without -Xmx: {color(str(java_without_xmx_count), unset_code)} "
        "(heap max unset; not included in the Xmx total below)"
    )
    rss = f"{total_rss_mb * unit_scale:.1f} {unit_label}"
    vsz = f"{total_vsz_mb * unit_scale:.1f} {unit_label}"
    xms = f"{total_xms_mb * unit_scale} {unit_label}"
    xmx = f"{total_xmx_mb * unit_scale} {unit_label}"
    print(f"Total Java resident memory in use (RSS): {color(rss, '1;36')}")
    print(f"Total Java virtual memory size (VSZ): {color(vsz, '1')}")
    print(f"Total Java initial heap memory (Xms, last match used): {color(xms, '1')}")
    print(f"Total Java max heap memory (Xmx, last match used): {color(xmx, '1;32')}")


if __name__ == "__main__":
    main()
