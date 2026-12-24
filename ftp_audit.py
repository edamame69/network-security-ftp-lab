#!/usr/bin/env python3
"""Audit a small Ubuntu FTP/FTPS/SFTP lab and write a PASS/FAIL report.

Designed for the lab layout used in this exercise:
  FTP user/root: /srv/ftp/ftpuser, upload: /srv/ftp/ftpuser/upload
  SFTP user/root: /srv/sftp/sftpuser, upload: /srv/sftp/sftpuser/upload

The script is read-only apart from writing the requested report file. It does not
change configuration, ban/unban addresses, or attempt authentication.
"""
from __future__ import annotations

import argparse
import datetime as dt
import grp
import os
import pwd
import re
import stat
import subprocess
from pathlib import Path
from typing import Dict, List, Tuple


def run_cmd(args: List[str], timeout: int = 8) -> Tuple[int, str]:
    try:
        p = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout, check=False)
        return p.returncode, p.stdout.strip()
    except FileNotFoundError:
        return 127, f"Command not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"Command timed out: {' '.join(args)}"


def parse_key_value_config(path: Path) -> Tuple[Dict[str, str], Dict[str, List[int]], str]:
    values: Dict[str, str] = {}
    lines: Dict[str, List[int]] = {}
    if not path.is_file():
        return values, lines, f"Config file not found: {path}"
    for lineno, raw in enumerate(path.read_text(errors="replace").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip().lower()
        val = val.strip()
        if not key:
            continue
        values[key] = val
        lines.setdefault(key, []).append(lineno)
    return values, lines, ""


def bool_is(cfg: Dict[str, str], key: str, expected: str = "YES") -> bool:
    return cfg.get(key, "").strip().upper() == expected.upper()


def get_owner(path: Path) -> str:
    try:
        st = path.stat()
        return pwd.getpwuid(st.st_uid).pw_name
    except (OSError, KeyError):
        return "unknown"


def mode_text(path: Path) -> str:
    try:
        return stat.filemode(path.stat().st_mode) + f" ({stat.S_IMODE(path.stat().st_mode):04o})"
    except OSError:
        return "unavailable"


def safe_read(path: Path, max_lines: int = 10000) -> List[str]:
    try:
        lines = path.read_text(errors="replace").splitlines()
        return lines[-max_lines:]
    except (OSError, UnicodeError):
        return []


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only FTP/FTPS/SFTP/Fail2ban audit")
    ap.add_argument("--stage", choices=["before", "after", "manual"], default="manual",
                    help="Label the report as before or after hardening")
    ap.add_argument("--report", default="/var/tmp/ftp-audit-report.txt",
                    help="Output text report path")
    ap.add_argument("--vsftpd-conf", default="/etc/vsftpd.conf")
    ap.add_argument("--vsftpd-log", default="/var/log/vsftpd.log")
    ap.add_argument("--ftp-user", default="ftpuser")
    ap.add_argument("--ftp-root", default="/srv/ftp/ftpuser")
    ap.add_argument("--ftp-upload", default="/srv/ftp/ftpuser/upload")
    ap.add_argument("--sftp-user", default="sftpuser")
    ap.add_argument("--sftp-root", default="/srv/sftp/sftpuser")
    ap.add_argument("--sftp-upload", default="/srv/sftp/sftpuser/upload")
    ap.add_argument("--fail2ban-jail", default="vsftpd")
    args = ap.parse_args()

    results: List[Tuple[str, str, str]] = []
    info: List[str] = []

    def check(name: str, passed: bool, detail: str) -> None:
        results.append(("PASS" if passed else "FAIL", name, detail))

    cfg_path = Path(args.vsftpd_conf)
    cfg, cfg_lines, cfg_error = parse_key_value_config(cfg_path)
    check("vsftpd config exists", not cfg_error, cfg_error or str(cfg_path))

    if not cfg_error:
        important = [
            ("Anonymous login disabled", "anonymous_enable", "NO"),
            ("Anonymous upload disabled", "anon_upload_enable", "NO"),
            ("Anonymous mkdir disabled", "anon_mkdir_write_enable", "NO"),
            ("Anonymous other write disabled", "anon_other_write_enable", "NO"),
            ("Local users enabled", "local_enable", "YES"),
            ("Local FTP write enabled for controlled upload", "write_enable", "YES"),
            ("Local users chrooted", "chroot_local_user", "YES"),
            ("Active FTP PORT disabled", "port_enable", "NO"),
            ("PORT promiscuous mode disabled", "port_promiscuous", "NO"),
            ("FTPS/TLS enabled", "ssl_enable", "YES"),
            ("TLS required for local logins", "force_local_logins_ssl", "YES"),
            ("TLS required for local data channel", "force_local_data_ssl", "YES"),
            ("FTP protocol logging enabled", "log_ftp_protocol", "YES"),
            ("Transfer logging enabled", "xferlog_enable", "YES"),
            ("Passive FTP enabled", "pasv_enable", "YES"),
        ]
        for label, key, expected in important:
            actual = cfg.get(key, "(missing)")
            check(label, bool_is(cfg, key, expected), f"{key}={actual}; expected {expected}")
        watched = [k for _, k, _ in important]
        dups = [f"{k} lines {cfg_lines[k]}" for k in watched if len(cfg_lines.get(k, [])) > 1]
        check("No duplicate security-critical vsftpd settings", not dups,
              "; ".join(dups) if dups else "No duplicates found in checked settings")

        cert_path = Path(cfg.get("rsa_cert_file", "/etc/ssl/certs/vsftpd.crt"))
        key_path = Path(cfg.get("rsa_private_key_file", "/etc/ssl/private/vsftpd.key"))
        check("FTPS certificate exists", cert_path.is_file(), str(cert_path))
        check("FTPS private key exists", key_path.is_file(), str(key_path))
        if key_path.exists():
            key_mode = stat.S_IMODE(key_path.stat().st_mode)
            check("FTPS private key not accessible by group/others", (key_mode & 0o077) == 0,
                  f"{key_path}: mode {key_mode:04o}; expected no group/other permissions")

        list_file = Path(cfg.get("userlist_file", "/etc/vsftpd.user_list"))
        if bool_is(cfg, "userlist_enable", "YES") and bool_is(cfg, "userlist_deny", "NO"):
            entries = [x.strip() for x in safe_read(list_file) if x.strip() and not x.strip().startswith("#")]
            check("FTP allowlist contains configured FTP user", args.ftp_user in entries,
                  f"{list_file}: entries={entries}")
        else:
            check("FTP allowlist restricts login", False,
                  "Expected userlist_enable=YES and userlist_deny=NO for allow-list policy")

    # Service and listener status
    rc, output = run_cmd(["systemctl", "is-active", "vsftpd"])
    check("vsftpd service active", rc == 0 and output == "active", output or "no status")
    rc, output = run_cmd(["ss", "-lnt"])
    listener = any(line.startswith("LISTEN") and re.search(r":21\s", line) for line in output.splitlines())
    check("FTP control port 21 listening", rc == 0 and listener,
          "TCP/21 listener found" if listener else (output or "No listener found on TCP/21"))

    # FTP chroot ownership/mode and upload permissions
    ftp_root = Path(args.ftp_root)
    ftp_upload = Path(args.ftp_upload)
    if ftp_root.exists():
        st = ftp_root.stat()
        mode = stat.S_IMODE(st.st_mode)
        root_ok = st.st_uid == 0 and (mode & 0o022) == 0
        check("FTP chroot root owned by root and not group/world writable", root_ok,
              f"{ftp_root}: owner={get_owner(ftp_root)}, mode={mode_text(ftp_root)}")
    else:
        check("FTP chroot directory exists", False, str(ftp_root))
    if ftp_upload.exists():
        try:
            target_uid = pwd.getpwnam(args.ftp_user).pw_uid
            st = ftp_upload.stat()
            upload_ok = st.st_uid == target_uid and bool(st.st_mode & stat.S_IWUSR) and ftp_upload.is_dir()
            detail = f"{ftp_upload}: owner={get_owner(ftp_upload)}, mode={mode_text(ftp_upload)}"
        except KeyError:
            upload_ok = False
            detail = f"FTP account {args.ftp_user!r} does not exist"
        check("FTP upload directory writable by FTP user", upload_ok, detail)
    else:
        check("FTP upload directory exists", False, str(ftp_upload))

    # SFTP/SSH checks
    ssh_cfg = Path("/etc/ssh/sshd_config")
    rc, out = run_cmd(["sshd", "-t"])
    check("OpenSSH configuration syntax valid", rc == 0, out or "sshd -t returned success")
    rc, out = run_cmd(["systemctl", "is-active", "ssh"])
    check("SSH service active", rc == 0 and out == "active", out or "no status")

    # Prefer effective sshd config (includes Match processing); fall back to file text if unavailable.
    rc, effective = run_cmd(["sshd", "-T", "-C",
                             f"user={args.sftp_user},host=192.168.17.20,addr=192.168.17.20"])
    eff = {}
    if rc == 0:
        for line in effective.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                eff[parts[0].lower()] = parts[1].strip()
    sftp_expected = {
        "chrootdirectory": args.sftp_root,
        "forcecommand": "internal-sftp",
        "allowtcpforwarding": "no",
        "x11forwarding": "no",
    }
    if eff:
        for key, expected in sftp_expected.items():
            actual = eff.get(key, "(missing)")
            passed = actual.lower() == expected.lower()
            check(f"SFTP effective setting {key}", passed, f"actual={actual}; expected={expected}")
    elif ssh_cfg.is_file():
        lines = [x.strip() for x in ssh_cfg.read_text(errors="replace").splitlines()
                 if x.strip() and not x.strip().startswith("#")]
        text = "\n".join(lines).lower()
        for key, expected in sftp_expected.items():
            wanted = f"{key} {expected}".lower()
            passed = wanted in text
            check(f"SFTP config text contains {key}", passed,
                  f"searched for '{key} {expected}' (effective settings unavailable)")
    else:
        check("SFTP sshd configuration readable", False, str(ssh_cfg))

    try:
        sftp_pw = pwd.getpwnam(args.sftp_user)
        sftp_exists = True
    except KeyError:
        sftp_exists = False
        sftp_pw = None
    check("SFTP user exists", sftp_exists, args.sftp_user)
    if sftp_exists:
        try:
            group = grp.getgrnam("sftpusers")
            in_group = sftp_pw.pw_gid == group.gr_gid or args.sftp_user in group.gr_mem
            check("SFTP user belongs to sftpusers", in_group,
                  f"primary gid={sftp_pw.pw_gid}; sftpusers gid={group.gr_gid}; members={group.gr_mem}")
        except KeyError:
            check("SFTP group sftpusers exists", False, "Group not found")

    sftp_root = Path(args.sftp_root)
    sftp_upload = Path(args.sftp_upload)
    if sftp_root.exists():
        st = sftp_root.stat()
        mode = stat.S_IMODE(st.st_mode)
        ok = st.st_uid == 0 and (mode & 0o022) == 0
        check("SFTP chroot root owned by root and not group/world writable", ok,
              f"{sftp_root}: owner={get_owner(sftp_root)}, mode={mode_text(sftp_root)}")
    else:
        check("SFTP chroot directory exists", False, str(sftp_root))
    if sftp_upload.exists() and sftp_exists:
        st = sftp_upload.stat()
        ok = st.st_uid == sftp_pw.pw_uid and bool(st.st_mode & stat.S_IWUSR) and sftp_upload.is_dir()
        check("SFTP upload directory writable by SFTP user", ok,
              f"{sftp_upload}: owner={get_owner(sftp_upload)}, mode={mode_text(sftp_upload)}")
    else:
        check("SFTP upload directory exists", False, str(sftp_upload))

    # Fail2ban service and jail
    rc, out = run_cmd(["systemctl", "is-active", "fail2ban"])
    check("Fail2ban service active", rc == 0 and out == "active", out or "no status")
    rc, status_out = run_cmd(["fail2ban-client", "status"])
    jail_list_match = re.search(r"Jail list:\s*(.*)", status_out, re.IGNORECASE)
    jail_names = [x.strip() for x in jail_list_match.group(1).split(",") if x.strip()] if jail_list_match else []
    check("Fail2ban jail listed", rc == 0 and args.fail2ban_jail in jail_names,
          f"jails={jail_names}; target={args.fail2ban_jail}; detail={status_out[:300]}")
    rc, jail_out = run_cmd(["fail2ban-client", "status", args.fail2ban_jail])
    check("Fail2ban target jail status readable", rc == 0 and "Status for the jail" in jail_out,
          jail_out[:500] if jail_out else "No jail status returned")

    # Logs: existence and event counts are reported, not interpreted as security pass/fail.
    ftp_log = Path(args.vsftpd_log)
    log_lines = safe_read(ftp_log)
    check("vsftpd protocol log exists and readable", ftp_log.is_file() and bool(log_lines),
          f"{ftp_log}; readable lines in last 10000={len(log_lines)}")
    joined = "\n".join(log_lines)
    counts = {
        "PORT commands": len(re.findall(r"\bPORT\b", joined, re.IGNORECASE)),
        "STOR/upload commands": len(re.findall(r"\bSTOR\b", joined, re.IGNORECASE)),
        "RETR/download commands": len(re.findall(r"\bRETR\b", joined, re.IGNORECASE)),
        "authentication/failure indicators": len(re.findall(r"authentication failure|failed password|FAIL LOGIN|530 Login incorrect", joined, re.IGNORECASE)),
        "rejected PORT indicators": len(re.findall(r"Illegal PORT command|500 Illegal PORT", joined, re.IGNORECASE)),
    }
    info.append("Log event counts (informational; counts alone do not prove security):")
    info.extend([f"  - {name}: {count}" for name, count in counts.items()])
    xferlog = Path("/var/log/xferlog")
    info.append(f"/var/log/xferlog exists: {'yes' if xferlog.is_file() else 'no'}")
    authlog = Path("/var/log/auth.log")
    auth_lines = safe_read(authlog)
    auth_fail = sum(1 for line in auth_lines if "vsftpd" in line.lower() and
                    ("authentication failure" in line.lower() or "check pass" in line.lower()))
    info.append(f"/var/log/auth.log vsftpd authentication-related lines in last 10000: {auth_fail} "
                f"({'available' if authlog.is_file() else 'file absent'})")

    total = len(results)
    passed_count = sum(1 for r in results if r[0] == "PASS")
    failed_count = total - passed_count
    report = [
        "FTP/FTPS/SFTP SECURITY AUDIT REPORT",
        f"Stage: {args.stage}",
        f"Generated: {dt.datetime.now().astimezone().isoformat(timespec='seconds')}",
        f"Host: {os.uname().nodename}",
        f"Run as UID: {os.geteuid()} (run with sudo for complete checks)",
        f"Summary: {passed_count} PASS, {failed_count} FAIL, {total} checks",
        "",
        "CHECK RESULTS",
        "-------------",
    ]
    for state, name, detail in results:
        report.append(f"[{state}] {name}: {detail}")
    report.extend(["", "LOG OBSERVATIONS", "----------------"])
    report.extend(info)
    report.extend([
        "",
        "INTERPRETATION NOTES",
        "--------------------",
        "- FAIL means a configured check did not meet this script's expected lab baseline; review the detail.",
        "- A PASS for configuration does not replace functional testing from the Kali client.",
        "- Log event counts are informational; zero events does not prove a control works.",
        "- This script is read-only and does not change configuration, test passwords, or block/unblock IPs.",
    ])
    report_text = "\n".join(report) + "\n"
    out_path = Path(args.report)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report_text)
    except OSError as exc:
        print(f"ERROR: cannot write report {out_path}: {exc}")
        print(report_text)
        return 2
    print(report_text)
    print(f"Report saved to: {out_path}")
    return 0 if failed_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
