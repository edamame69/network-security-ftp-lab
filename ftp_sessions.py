#!/usr/bin/env python3
"""ftp_sessions.py - ghep kenh dieu khien FTP voi kenh du lieu tu file PCAP.

Doc PORT/EPRT/PASV/EPSV (va phan hoi 227/229) tren control connection, tim
SYN cua data connection tuong ung, roi xuat bang phien. Khong can thu vien ngoai.
Chi doc dinh dang pcap co dien (khong phai pcapng).
"""
import argparse
import csv
import glob
import ipaddress
import json
import re
import socket
import struct
import sys

SYN, RST, ACK = 0x02, 0x04, 0x10
XFER = ("LIST", "NLST", "MLSD", "RETR", "STOR", "APPE")


# ---------- doc pcap ----------
def read_packets(path):
    """Tra ve danh sach goi TCP/IPv4: dict(n, ts, src, sport, dst, dport, flags, seq, data)."""
    raw = open(path, "rb").read()
    magics = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
              b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if raw[:4] not in magics:
        sys.exit(f"{path}: khong phai pcap co dien (neu la pcapng, dung Wireshark: Save As -> pcap)")
    end, div = magics[raw[:4]]
    link = struct.unpack(end + "I", raw[20:24])[0]
    pkts, off, n = [], 24, 0
    while off + 16 <= len(raw):
        sec, frac, incl, _ = struct.unpack(end + "IIII", raw[off:off + 16])
        frame = raw[off + 16:off + 16 + incl]
        off += 16 + incl
        n += 1
        try:
            p = parse_tcp(frame, link)
        except (struct.error, IndexError):
            p = None                               # goi bi cat ngan, bo qua
        if p:
            p.update(n=n, ts=sec + frac / div)
            pkts.append(p)
    return pkts


def parse_tcp(frame, link):
    if link == 1:                                  # Ethernet
        eth, i = struct.unpack("!H", frame[12:14])[0], 14
        if eth == 0x8100:
            eth, i = struct.unpack("!H", frame[16:18])[0], 18
        if eth != 0x0800:
            return None
        ip = frame[i:]
    elif link == 113:                              # Linux cooked
        ip = frame[16:] if struct.unpack("!H", frame[14:16])[0] == 0x0800 else b""
    elif link == 101:                              # raw IP
        ip = frame
    else:
        return None
    if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
        return None
    ihl, total = (ip[0] & 15) * 4, struct.unpack("!H", ip[2:4])[0]
    if total == 0 or total > len(ip):              # TSO: card mang de total length = 0
        total = len(ip)
    tcp = ip[ihl:total]
    if len(tcp) < 20:
        return None
    sport, dport, seq = struct.unpack("!HHI", tcp[:8])
    doff = (tcp[12] >> 4) * 4
    return dict(src=socket.inet_ntoa(ip[12:16]), dst=socket.inet_ntoa(ip[16:20]),
                sport=sport, dport=dport, seq=seq, flags=tcp[13], data=tcp[doff:])


# ---------- control channel ----------
def control_events(pkts, port):
    """Nhom goi theo control connection; tra ve {flow: {...}}."""
    flows = {}
    for p in pkts:
        if p["dport"] == port:
            key, side = (p["src"], p["sport"], p["dst"], p["dport"]), "C"
        elif p["sport"] == port:
            key, side = (p["dst"], p["dport"], p["src"], p["sport"]), "S"
        else:
            continue
        f = flows.setdefault(key, dict(events=[], buf={"C": b"", "S": b""}, seen=set(),
                                       tls=False, first_ts=p["ts"]))
        if not p["data"] or (side, p["seq"]) in f["seen"]:
            continue                               # bo ACK rong va goi truyen lai
        f["seen"].add((side, p["seq"]))
        if f["tls"] or (p["data"][0] in (0x14, 0x15, 0x16, 0x17) and p["data"][1:2] == b"\x03"):
            f["tls"] = True                        # tu day kenh dieu khien da ma hoa
            continue
        f["buf"][side] += p["data"]
        while b"\r\n" in f["buf"][side]:
            line, f["buf"][side] = f["buf"][side].split(b"\r\n", 1)
            f["events"].append((p["n"], p["ts"], side, line.decode("latin-1")))
    return flows


def parse_sessions(flow_key, flow):
    """Tu cac dong lenh/phan hoi, tao danh sach phien du lieu (mot phien moi lan thuong luong)."""
    client_ip, _, server_ip, _ = flow_key
    sessions, pending = [], None
    for n, ts, side, line in flow["events"]:
        if side == "C":
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd in ("PASV", "EPSV"):
                pending = dict(mode=cmd, cmd_n=n)
            elif cmd in ("PORT", "EPRT"):
                s = dict(mode=cmd, cmd_n=n, ts=ts)
                try:
                    if cmd == "PORT":
                        v = arg.split(",")
                        s["ip"], s["port"] = ".".join(v[:4]), int(v[4]) * 256 + int(v[5])
                    else:
                        v = arg.split(arg[0])
                        s["ip"], s["port"] = v[2], int(v[3])
                except (ValueError, IndexError):
                    continue                       # lenh sai dinh dang, bo qua
                s["initiator"] = "server"
                sessions.append(s)
            elif cmd in XFER and sessions and "xfer" not in sessions[-1]:
                sessions[-1]["xfer"] = dict(cmd=f"{cmd} {arg}".strip(), status="?")
        else:
            code = line[:3]
            if pending and code == "227":
                m = re.search(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)", line)
                if m:
                    v = list(map(int, m.groups()))
                    sessions.append(dict(pending, ts=ts, resp_n=n, ip=".".join(map(str, v[:4])),
                                         port=v[4] * 256 + v[5], initiator="client"))
                pending = None
            elif pending and code == "229":
                m = re.search(r"\|(\d*)\|([^|]*)\|(\d+)\|", line)
                if m:
                    sessions.append(dict(pending, ts=ts, resp_n=n, ip=m.group(2) or server_ip,
                                         port=int(m.group(3)), initiator="client"))
                pending = None
            elif pending and code.isdigit() and code[0] in "45":
                sessions.append(dict(pending, ts=ts, resp_n=n, ip="-", port=None, initiator="client",
                                     error=line))
                pending = None
            elif sessions and "xfer" in sessions[-1] and code.isdigit() \
                    and sessions[-1]["xfer"]["status"] == "?":
                x = sessions[-1]["xfer"]
                if code in ("226", "250"):
                    x["status"] = "OK"
                elif code[:1] in "45":
                    x["status"] = "FAIL " + code
    return sessions


# ---------- ghep data connection ----------
def find_data(sess, pkts, client_ip, server_ip, used):
    """Tim SYN cua data connection va xem ben kia tra loi SYN-ACK hay RST."""
    sess.update(data="-", result="NO_SYN")
    if sess.get("port") is None:
        sess["result"] = "NO_PORT"
        return
    for p in pkts:
        if p["ts"] < sess["ts"] or p["n"] in used or p["dport"] != sess["port"]:
            continue
        if not (p["flags"] & SYN) or p["flags"] & ACK:
            continue
        if sess["initiator"] == "client":
            ok = p["src"] == client_ip and p["dst"] in (server_ip, sess["ip"])
        else:
            ok = p["src"] == server_ip and p["dst"] in (client_ip, sess["ip"])
        if not ok:
            continue
        used.add(p["n"])
        sess["data"] = f'{p["src"]}:{p["sport"]} -> {p["dst"]}:{p["dport"]}'
        sess["syn_n"], sess["data_dst"] = p["n"], p["dst"]
        sess["result"] = "NO_REPLY"
        for q in pkts:
            if (q["src"], q["sport"], q["dst"], q["dport"]) == (p["dst"], p["dport"], p["src"], p["sport"]) \
                    and q["ts"] >= p["ts"]:
                if q["flags"] & RST:
                    sess["result"] = "REFUSED"
                    break
                if q["flags"] & SYN and q["flags"] & ACK:
                    sess["result"] = "OK"
                    break
        return


def add_flags(sessions, server_ip):
    for i, s in enumerate(sessions):
        s["flags"] = []
        try:
            private = ipaddress.ip_address(s["ip"]).is_private
        except ValueError:
            private = False
        if s["mode"] == "PASV" and s["ip"] != server_ip:
            s["flags"].append(f"IP_MISMATCH(announced {s['ip']}, connected {server_ip})"
                              + (" private" if private else ""))
        nxt = sessions[i + 1] if i + 1 < len(sessions) else None
        if s["mode"] in ("PASV", "EPSV") and s["result"] != "OK" and nxt and nxt["mode"] in ("PORT", "EPRT"):
            s["flags"].append(f"FALLBACK->{nxt['mode']}")
            nxt["flags"] = nxt.get("flags", []) + [f"FALLBACK_FROM_{s['mode']}"]


# ---------- chay ----------
def analyse(path, port):
    pkts = read_packets(path)
    out = []
    for key, flow in control_events(pkts, port).items():
        client_ip, client_port, server_ip, _ = key
        sessions, used = parse_sessions(key, flow), set()
        for s in sessions:
            find_data(s, pkts, client_ip, server_ip, used)
        add_flags(sessions, server_ip)
        out.append(dict(file=path, control=f"{client_ip}:{client_port} -> {server_ip}:{port}",
                        tls=flow["tls"], sessions=sessions, lines=len(flow["events"])))
    return out


def print_report(res):
    for r in res:
        print(f"\n== {r['file']}\n   control: {r['control']}")
        if r["tls"]:
            print("   ! Kenh dieu khien chuyen sang TLS: lenh PORT/PASV/EPSV khong doc duoc, khong ghep duoc data channel.")
        if not r["sessions"] and not r["tls"]:
            print("   (khong thay PORT/EPRT/PASV/EPSV)")
        for i, s in enumerate(r["sessions"], 1):
            ann = f"{s['ip']}:{s['port']}" if s.get("port") else s.get("error", "-")
            x = s.get("xfer")
            print(f"   #{i} {s['mode']:<4} announced={ann:<22} data=[{s['data']}] "
                  f"result={s['result']:<9} transfer={(x['cmd'] + ' ' + x['status']) if x else '-'}")
            for f in s["flags"]:
                print(f"        ! {f}")
        masked = [s for s in r["sessions"] if any(f.startswith("FALLBACK->") for f in s["flags"])]
        if masked and any(s.get("xfer", {}).get("status") == "OK" for s in r["sessions"]):
            print("   ! Transfer thanh cong nhung che mat loi passive nho fallback sang Active.")


def main():
    ap = argparse.ArgumentParser(description="Ghep control channel FTP voi data channel tu PCAP")
    ap.add_argument("files", nargs="+", help="file .pcap (ho tro wildcard)")
    ap.add_argument("--port", type=int, default=21, help="cong control (mac dinh 21)")
    ap.add_argument("--csv", help="ghi ket qua ra file CSV")
    ap.add_argument("--json", help="ghi ket qua ra file JSON")
    a = ap.parse_args()
    paths = sorted({p for pat in a.files for p in glob.glob(pat)})
    if not paths:
        sys.exit("khong tim thay file nao")
    res = [r for p in paths for r in analyse(p, a.port)]
    print_report(res)
    if a.csv:
        with open(a.csv, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["file", "control", "mode", "announced", "data_connection", "result", "transfer", "flags"])
            for r in res:
                for s in r["sessions"]:
                    x = s.get("xfer")
                    ann = f"{s['ip']}:{s['port']}" if s.get("port") else s.get("error", "-")
                    w.writerow([r["file"], r["control"], s["mode"], ann, s["data"],
                                s["result"], f"{x['cmd']} {x['status']}" if x else "", "; ".join(s["flags"])])
    if a.json:
        json.dump(res, open(a.json, "w"), indent=2, ensure_ascii=False)


if __name__ == "__main__":
    main()
