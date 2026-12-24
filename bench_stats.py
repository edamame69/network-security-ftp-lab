#!/usr/bin/env python3
"""bench_stats.py - tóm tắt file CSV của bench.sh.

Bỏ lần làm nóng (warm=1) và các lần lỗi (rc != 0). Với mỗi (tệp, hướng, giao thức)
tính: số lần đo, thời gian trung bình ± độ lệch chuẩn, throughput MiB/s,
và tỉ lệ so với FTP (>1 nghĩa là chậm hơn FTP).

    python3 bench_stats.py results-xxxx.csv            # in bảng
    python3 bench_stats.py results-xxxx.csv --csv ket_qua_do.csv
"""
import argparse
import csv
import statistics as st
import sys
from collections import defaultdict

CASE_ORDER = ["tiny", "1MB", "10MB", "100MB", "small"]
PROTO_ORDER = ["ftp", "ftps", "sftp-curl", "sftp-ssh", "sftp-ssh-aes"]
CASE_LABEL = {"tiny": "1 KB", "1MB": "1 MB", "10MB": "10 MB", "100MB": "100 MB", "small": "100 tệp x 10 KB"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_file")
    ap.add_argument("--csv", help="ghi bảng tóm tắt ra CSV")
    a = ap.parse_args()

    ok = defaultdict(list)       # (case, dir, proto) -> [seconds]
    bad = defaultdict(int)       # số lần lỗi
    size = {}
    with open(a.csv_file, newline="") as f:
        for r in csv.DictReader(f):
            if r["warm"] == "1":
                continue
            k = (r["case"], r["dir"], r["proto"])
            size[r["case"]] = int(r["bytes"])
            if r["rc"] != "0":
                bad[k] += 1
            else:
                ok[k].append(float(r["seconds"]))
    if not ok and not bad:
        sys.exit("không có dòng đo nào (chỉ có lần làm nóng?)")

    def key(k):
        c, d, p = k
        return (CASE_ORDER.index(c) if c in CASE_ORDER else 99, d,
                PROTO_ORDER.index(p) if p in PROTO_ORDER else 99)

    rows, base = [], {}
    for k in sorted(set(ok) | set(bad), key=key):
        t = ok.get(k, [])
        c, d, p = k
        if t:
            mean = st.mean(t)
            sd = st.stdev(t) if len(t) > 1 else 0.0
            mibs = [size[c] / 1048576 / x for x in t]
            row = dict(case=c, dir=d, proto=p, n=len(t), fail=bad.get(k, 0), mean_s=mean, sd_s=sd,
                       median_s=st.median(t), mibs=st.mean(mibs), mibs_sd=st.stdev(mibs) if len(mibs) > 1 else 0.0)
            if p == "ftp":
                base[(c, d)] = mean
        else:
            row = dict(case=c, dir=d, proto=p, n=0, fail=bad[k], mean_s=float("nan"), sd_s=0, median_s=0,
                       mibs=0, mibs_sd=0)
        rows.append(row)
    for r in rows:
        b = base.get((r["case"], r["dir"]))
        r["vs_ftp"] = r["mean_s"] / b if b and r["n"] else float("nan")

    hdr = f'{"Tệp":<16}{"Hướng":<6}{"Giao thức":<14}{"n":>3}{"lỗi":>4}{"Thời gian (s)":>20}{"MiB/s":>16}{"so với FTP":>12}'
    print(hdr)
    print("-" * len(hdr))
    last = None
    for r in rows:
        if last and last != (r["case"], r["dir"]):
            print()
        last = (r["case"], r["dir"])
        t = f'{r["mean_s"]:.3f} ± {r["sd_s"]:.3f}' if r["n"] else "-"
        m = f'{r["mibs"]:.1f} ± {r["mibs_sd"]:.1f}' if r["n"] else "-"
        v = f'{r["vs_ftp"]:.2f}x' if r["vs_ftp"] == r["vs_ftp"] else "-"
        print(f'{CASE_LABEL.get(r["case"], r["case"]):<16}{r["dir"]:<6}{r["proto"]:<14}{r["n"]:>3}{r["fail"]:>4}{t:>20}{m:>16}{v:>12}')

    if any(r["fail"] for r in rows):
        print("\n! Có lần đo bị lỗi (cột 'lỗi'). Các lần đó bị loại khỏi trung bình, hãy xem cột rc trong CSV.")
    if a.csv:
        with open(a.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["case", "dir", "proto", "n", "fail", "mean_s", "sd_s", "median_s", "mib_s", "mib_s_sd", "vs_ftp"])
            for r in rows:
                w.writerow([r["case"], r["dir"], r["proto"], r["n"], r["fail"], f'{r["mean_s"]:.4f}',
                            f'{r["sd_s"]:.4f}', f'{r["median_s"]:.4f}', f'{r["mibs"]:.2f}', f'{r["mibs_sd"]:.2f}',
                            f'{r["vs_ftp"]:.3f}'])
        print(f"\nĐã ghi {a.csv}")


if __name__ == "__main__":
    main()
