#!/usr/bin/env python3
"""
Tito Hardening - read-only Linux server hardening audit.

Inspects a running host (or a mounted copy of one) and scores it across
ssh, accounts, sudo, file permissions, kernel network settings, exposed
services, firewall, updates, logging and time sync. Every finding carries
what is wrong and the command that fixes it.

Design rules:
  * Read-only. Configuration is read, never written. Nothing is installed,
    restarted or changed. The only commands it runs are a small fixed set of
    read-only queries, listed in READ_ONLY_COMMANDS, and --no-commands turns
    even those off.
  * Python 3.8+ standard library only.

Use it only on systems you are authorised to review.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import platform
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

VERSION = "1.0.0"

PASS = "pass"
WARN = "warn"
FAIL = "fail"
UNKNOWN = "unknown"
INFO = "info"

STATUS_ORDER = {FAIL: 0, WARN: 1, UNKNOWN: 2, PASS: 3, INFO: 4}
CREDIT = {PASS: 1.0, WARN: 0.5, FAIL: 0.0}

READ_ONLY_COMMANDS = (
    ("systemctl", "is-active"),
    ("systemctl", "is-enabled"),
    ("ufw", "status"),
    ("firewall-cmd", "--state"),
    ("nft", "list"),
    ("iptables-save",),
    ("ss", "-H"),
    ("timedatectl", "show"),
    ("getenforce",),
    ("aa-status",),
    ("sestatus",),
)


@dataclass
class Check:
    id: str
    title: str
    category: str
    status: str
    weight: int
    detail: str
    remediation: str = ""
    evidence: List[str] = field(default_factory=list)

    @property
    def counts_for_score(self) -> bool:
        return self.status in CREDIT


class Host:
    """Read-only view of a host filesystem plus a few read-only commands."""

    def __init__(self, root: str = "/", allow_commands: bool = True):
        self.root = root.rstrip("/")
        self.allow_commands = allow_commands and self.root in ("", "/")
        self._commands: Dict[Tuple[str, ...], Tuple[int, str]] = {}

    def path(self, absolute: str) -> str:
        if not self.root:
            return absolute
        return self.root + absolute

    def read(self, absolute: str, limit: int = 4_000_000) -> Optional[str]:
        try:
            with open(self.path(absolute), "r", encoding="utf-8", errors="replace") as handle:
                return handle.read(limit)
        except OSError:
            return None

    def exists(self, absolute: str) -> bool:
        return os.path.exists(self.path(absolute))

    def isdir(self, absolute: str) -> bool:
        return os.path.isdir(self.path(absolute))

    def stat(self, absolute: str) -> Optional[os.stat_result]:
        try:
            return os.stat(self.path(absolute))
        except OSError:
            return None

    def mode(self, absolute: str) -> Optional[int]:
        info = self.stat(absolute)
        return None if info is None else stat.S_IMODE(info.st_mode)

    def owner(self, absolute: str) -> Optional[str]:
        info = self.stat(absolute)
        if info is None:
            return None
        try:
            return pwd.getpwuid(info.st_uid).pw_name
        except KeyError:
            return str(info.st_uid)

    def glob(self, pattern: str) -> List[str]:
        matches = sorted(glob.glob(self.path(pattern)))
        prefix = self.root
        return [match[len(prefix):] if prefix and match.startswith(prefix) else match for match in matches]

    def run(self, argv: Sequence[str], timeout: int = 10) -> Tuple[int, str]:
        """Run one of the fixed read-only commands. Anything else is refused."""
        key = tuple(argv)
        if key in self._commands:
            return self._commands[key]
        allowed = any(key[: len(prefix)] == prefix for prefix in READ_ONLY_COMMANDS)
        if not self.allow_commands or not allowed or shutil.which(argv[0]) is None:
            result = (127, "")
        else:
            try:
                completed = subprocess.run(
                    list(argv), capture_output=True, text=True, timeout=timeout, shell=False,
                )
                result = (completed.returncode, (completed.stdout or "") + (completed.stderr or ""))
            except (OSError, subprocess.SubprocessError):
                result = (126, "")
        self._commands[key] = result
        return result

    def sysctl(self, key: str) -> Optional[str]:
        text = self.read("/proc/sys/" + key.replace(".", "/"), limit=4096)
        return text.strip() if text is not None else None


def mk(check_id: str, title: str, category: str, status: str, weight: int, detail: str,
       remediation: str = "", evidence: Optional[Sequence[str]] = None) -> Check:
    return Check(
        id=check_id, title=title, category=category, status=status, weight=weight,
        detail=detail, remediation=remediation, evidence=list(evidence or []),
    )


# --------------------------------------------------------------------------
# SSH configuration
# --------------------------------------------------------------------------

def parse_sshd_config(host: Host) -> Dict[str, List[str]]:
    """Effective sshd settings: key -> values in file order, includes expanded."""
    values: Dict[str, List[str]] = {}
    seen: set = set()

    def load(path: str) -> None:
        if path in seen:
            return
        seen.add(path)
        text = host.read(path)
        if text is None:
            return
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            match = re.match(r"(?i)^(\w+)(?:\s*=\s*|\s+)(.*)$", line)
            if not match:
                continue
            key = match.group(1).lower()
            value = match.group(2).strip()
            if key == "include":
                pattern = value if value.startswith("/") else os.path.join(os.path.dirname(path), value)
                for extra in host.glob(pattern):
                    load(extra)
                continue
            values.setdefault(key, []).append(value)

    load("/etc/ssh/sshd_config")
    return values


def first(values: Dict[str, List[str]], key: str, default: Optional[str] = None) -> Optional[str]:
    items = values.get(key)
    return items[0] if items else default


def check_ssh(host: Host) -> List[Check]:
    category = "SSH"
    config = parse_sshd_config(host)
    checks: List[Check] = []
    if not config:
        checks.append(mk("ssh.config", "sshd configuration readable", category, UNKNOWN, 3,
                         "Could not read /etc/ssh/sshd_config, so the SSH checks were skipped.",
                         "Run as root to include SSH configuration in the audit."))
        return checks

    root_login = (first(config, "permitrootlogin", "prohibit-password") or "").lower()
    if root_login == "yes":
        checks.append(mk("ssh.permit_root_login", "Direct root login over SSH", category, FAIL, 4,
                         "PermitRootLogin is yes: root can sign in over SSH directly.",
                         "Set 'PermitRootLogin no' (or prohibit-password) in /etc/ssh/sshd_config and reload sshd.",
                         ["PermitRootLogin " + root_login]))
    elif root_login in ("prohibit-password", "without-password", "no", "forced-commands-only"):
        checks.append(mk("ssh.permit_root_login", "Direct root login over SSH", category, PASS, 4,
                         "PermitRootLogin is %s." % root_login))
    else:
        checks.append(mk("ssh.permit_root_login", "Direct root login over SSH", category, WARN, 4,
                         "PermitRootLogin has an unrecognised value (%s)." % root_login,
                         "Set 'PermitRootLogin no' and reload sshd."))

    password_auth = (first(config, "passwordauthentication", "yes") or "").lower()
    if password_auth == "yes":
        checks.append(mk("ssh.password_authentication", "Password authentication over SSH", category, WARN, 3,
                         "PasswordAuthentication is yes: every account can be attacked by password guessing.",
                         "Move users to SSH keys, then set 'PasswordAuthentication no' and reload sshd.",
                         ["PasswordAuthentication yes"]))
    else:
        checks.append(mk("ssh.password_authentication", "Password authentication over SSH", category, PASS, 3,
                         "PasswordAuthentication is %s." % password_auth))

    empty = (first(config, "permitemptypasswords", "no") or "").lower()
    if empty == "yes":
        checks.append(mk("ssh.permit_empty_passwords", "Empty SSH passwords", category, FAIL, 4,
                         "PermitEmptyPasswords is yes: accounts with no password can log in.",
                         "Set 'PermitEmptyPasswords no' and reload sshd."))
    else:
        checks.append(mk("ssh.permit_empty_passwords", "Empty SSH passwords", category, PASS, 4,
                         "PermitEmptyPasswords is %s." % empty))

    tries = first(config, "maxauthtries", "6")
    try:
        tries_value = int(str(tries))
    except ValueError:
        tries_value = 6
    checks.append(mk("ssh.max_auth_tries", "Authentication attempts per connection", category,
                     PASS if tries_value <= 4 else WARN, 2,
                     "MaxAuthTries is %d." % tries_value,
                     "" if tries_value <= 4 else "Lower MaxAuthTries to 3 or 4 to slow password guessing."))

    grace = first(config, "logingracetime", "120")
    try:
        grace_value = int(re.sub(r"\D", "", str(grace)) or 120)
    except ValueError:
        grace_value = 120
    checks.append(mk("ssh.login_grace_time", "Login grace time", category,
                     PASS if grace_value <= 60 else WARN, 1,
                     "LoginGraceTime is %d seconds." % grace_value,
                     "" if grace_value <= 60 else "Set LoginGraceTime to 30 or 60 seconds."))

    x11 = (first(config, "x11forwarding", "no") or "").lower()
    checks.append(mk("ssh.x11_forwarding", "X11 forwarding", category,
                     WARN if x11 == "yes" else PASS, 1,
                     "X11Forwarding is %s." % x11,
                     "Set 'X11Forwarding no' unless graphical forwarding is required." if x11 == "yes" else ""))

    tcp_fwd = (first(config, "allowtcpforwarding", "yes") or "").lower()
    checks.append(mk("ssh.allow_tcp_forwarding", "TCP forwarding over SSH", category,
                     WARN if tcp_fwd in ("yes", "all") else PASS, 1,
                     "AllowTcpForwarding is %s." % tcp_fwd,
                     "Set 'AllowTcpForwarding no' if users do not need tunnelling." if tcp_fwd in ("yes", "all") else ""))

    alive = first(config, "clientaliveinterval", "0")
    try:
        alive_value = int(re.sub(r"\D", "", str(alive)) or 0)
    except ValueError:
        alive_value = 0
    checks.append(mk("ssh.client_alive_interval", "Idle SSH sessions time out", category,
                     PASS if alive_value > 0 else WARN, 1,
                     "ClientAliveInterval is %d seconds." % alive_value,
                     "" if alive_value > 0 else "Set ClientAliveInterval 300 and ClientAliveCountMax 2 to drop idle sessions."))

    port = first(config, "port", "22")
    checks.append(mk("ssh.port", "SSH port", category, INFO, 0,
                     "sshd listens on port %s." % port,
                     "Changing the port reduces noise but is not a security control on its own."))

    allow = first(config, "allowusers") or first(config, "allowgroups")
    checks.append(mk("ssh.allow_list", "SSH access restricted to named users or groups", category,
                     PASS if allow else INFO, 1,
                     "AllowUsers/AllowGroups: %s" % (allow or "not set"),
                     "" if allow else "Consider AllowGroups to limit who may reach sshd at all."))
    return checks


# --------------------------------------------------------------------------
# Accounts, passwords and sudo
# --------------------------------------------------------------------------

def parse_passwd(host: Host) -> List[Dict[str, str]]:
    text = host.read("/etc/passwd")
    if text is None:
        return []
    rows = []
    for line in text.splitlines():
        fields = line.strip().split(":")
        if len(fields) < 7:
            continue
        rows.append({
            "name": fields[0], "uid": fields[2], "gid": fields[3],
            "gecos": fields[4], "home": fields[5], "shell": fields[6],
        })
    return rows


def parse_shadow(host: Host) -> Optional[Dict[str, Dict[str, str]]]:
    text = host.read("/etc/shadow")
    if text is None:
        return None
    rows = {}
    for line in text.splitlines():
        fields = line.strip().split(":")
        if len(fields) < 9:
            continue
        rows[fields[0]] = {
            "password": fields[1], "last_change": fields[2], "min": fields[3],
            "max": fields[4], "warn": fields[5], "inactive": fields[6], "expire": fields[7],
        }
    return rows


def check_accounts(host: Host) -> List[Check]:
    category = "Accounts"
    checks: List[Check] = []
    accounts = parse_passwd(host)
    if not accounts:
        checks.append(mk("acct.passwd", "Local accounts readable", category, UNKNOWN, 3,
                         "Could not read /etc/passwd on this target.",
                         "Run the audit against the host's own filesystem."))
        return checks

    zero = [row["name"] for row in accounts if row["uid"] == "0" and row["name"] != "root"]
    checks.append(mk("acct.uid_zero", "Only root has UID 0", category, FAIL if zero else PASS, 5,
                     "Accounts with UID 0: %s" % (", ".join(zero) if zero else "root only"),
                     "Remove UID 0 from any other account; it is a second root login." if zero else ""))

    non_login = ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false", "/bin/sync", "/usr/bin/sync")
    shells = [row for row in accounts if row["shell"] not in non_login]
    system_with_shell = [row["name"] for row in shells if row["name"] != "root" and int(row["uid"] or 0) < 1000]
    checks.append(mk("acct.system_shells", "System accounts cannot log in", category,
                     WARN if system_with_shell else PASS, 2,
                     "System accounts with a login shell: %s" % (", ".join(system_with_shell) or "none"),
                     "Set the shell of service accounts to /usr/sbin/nologin." if system_with_shell else ""))

    shadow = parse_shadow(host)
    if shadow is None:
        checks.append(mk("acct.empty_passwords", "No account with an empty password", category, UNKNOWN, 5,
                         "/etc/shadow is not readable, so empty passwords could not be checked.",
                         "Run as root to include shadow-based account checks."))
        checks.append(mk("acct.password_aging", "Password expiry configured", category, UNKNOWN, 2,
                         "/etc/shadow is not readable, so password aging could not be checked.",
                         "Run as root to include password aging in the audit."))
    else:
        empty = [name for name, row in shadow.items() if row["password"] == ""]
        checks.append(mk("acct.empty_passwords", "No account with an empty password", category,
                         FAIL if empty else PASS, 5,
                         "Accounts with an empty password: %s" % (", ".join(empty) or "none"),
                         "Lock these accounts with 'passwd -l <user>' or set a password immediately." if empty else "",
                         empty[:10]))
        never = []
        for name, row in shadow.items():
            if row["password"].startswith(("!", "*")) or not row["password"]:
                continue
            if row["max"] in ("", "99999", "-1"):
                never.append(name)
        checks.append(mk("acct.password_aging", "Password expiry configured", category,
                         WARN if never else PASS, 2,
                         "Accounts whose password never expires: %s" % (", ".join(never[:10]) or "none"),
                         "Set PASS_MAX_DAYS 365 (or your policy) in /etc/login.defs and run chage for existing accounts."
                         if never else ""))

    login_defs = host.read("/etc/login.defs") or ""
    max_days = re.search(r"(?m)^\s*PASS_MAX_DAYS\s+(\d+)", login_defs)
    value = int(max_days.group(1)) if max_days else 99999
    checks.append(mk("acct.login_defs", "Password policy in login.defs", category,
                     PASS if value <= 365 else WARN, 2,
                     "PASS_MAX_DAYS is %d." % value,
                     "" if value <= 365 else "Set PASS_MAX_DAYS to 365 or less in /etc/login.defs."))

    keys = host.glob("/root/.ssh/authorized_keys")
    if keys:
        mode = host.mode("/root/.ssh/authorized_keys")
        readable = mode is not None and (mode & 0o077) != 0
        checks.append(mk("acct.root_keys_perms", "Root authorized_keys permissions", category,
                         FAIL if readable else PASS, 2,
                         "Mode of /root/.ssh/authorized_keys is %s" % (oct(mode) if mode is not None else "unknown"),
                         "Run: chmod 600 /root/.ssh/authorized_keys" if readable else ""))
    return checks


def check_sudo(host: Host) -> List[Check]:
    category = "Sudo"
    checks: List[Check] = []
    files = ["/etc/sudoers"] + host.glob("/etc/sudoers.d/*")
    texts = {path: host.read(path) for path in files}
    available = {path: text for path, text in texts.items() if text is not None}
    if not available:
        return [mk("sudo.config", "sudo policy readable", category, UNKNOWN, 3,
                   "/etc/sudoers is not readable, so sudo rules were not reviewed.",
                   "Run as root to include sudo policy in the audit.")]

    nopasswd: List[str] = []
    wide: List[str] = []
    for path, text in available.items():
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("Defaults"):
                continue
            if "nopasswd" in stripped.lower():
                nopasswd.append("%s: %s" % (path, stripped))
            if re.search(r"ALL\s*=\s*\(ALL(:ALL)?\)\s*ALL", stripped):
                wide.append("%s: %s" % (path, stripped))

    checks.append(mk("sudo.nopasswd", "sudo does not skip the password", category,
                     WARN if nopasswd else PASS, 3,
                     "NOPASSWD rules: %d" % len(nopasswd),
                     "Remove NOPASSWD where it is not strictly needed for automation." if nopasswd else "",
                     nopasswd[:5]))
    checks.append(mk("sudo.wide_rules", "sudo grants are scoped", category,
                     INFO if wide else PASS, 1,
                     "Full ALL=(ALL) ALL grants: %d" % len(wide),
                     "Prefer named command lists over full sudo." if wide else "",
                     wide[:5]))

    mode = host.mode("/etc/sudoers")
    if mode is None:
        checks.append(mk("sudo.permissions", "sudoers file permissions", category, UNKNOWN, 3,
                         "/etc/sudoers permissions could not be read."))
    else:
        too_open = bool(mode & 0o007) or bool(mode & 0o020)
        checks.append(mk("sudo.permissions", "sudoers file permissions", category,
                         FAIL if too_open else PASS, 4,
                         "Mode of /etc/sudoers is %s" % oct(mode),
                         "Run: chmod 440 /etc/sudoers" if too_open else ""))
    return checks


# --------------------------------------------------------------------------
# File permissions
# --------------------------------------------------------------------------

SENSITIVE_FILES = (
    ("/etc/shadow", 0o007, FAIL, 5, "only root may read the password hashes"),
    ("/etc/gshadow", 0o007, FAIL, 3, "only root may read the group password file"),
    ("/etc/passwd", 0o022, WARN, 3, "the account database must not be group- or world-writable"),
    ("/etc/group", 0o022, WARN, 2, "the group database must not be group- or world-writable"),
    ("/etc/ssh/sshd_config", 0o022, FAIL, 4, "sshd configuration must not be writable by others"),
    ("/etc/crontab", 0o022, FAIL, 3, "the system crontab must not be writable by others"),
)


def world_writable_scan(host: Host, roots: Sequence[str], limit: int = 20000) -> List[str]:
    found: List[str] = []
    examined = 0
    for root in roots:
        base = host.path(root)
        if not os.path.isdir(base):
            continue
        for current, dirs, files in os.walk(base):
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
            for name in files:
                examined += 1
                if examined > limit:
                    return found
                full = os.path.join(current, name)
                try:
                    info = os.lstat(full)
                except OSError:
                    continue
                if not stat.S_ISREG(info.st_mode):
                    continue
                if info.st_mode & stat.S_IWOTH:
                    rel = full[len(host.root):] if host.root and full.startswith(host.root) else full
                    found.append(rel)
                    if len(found) >= 10:
                        return found
    return found


def check_permissions(host: Host) -> List[Check]:
    category = "File permissions"
    checks: List[Check] = []
    for path, mask, bad_status, weight, note in SENSITIVE_FILES:
        mode = host.mode(path)
        if mode is None:
            continue
        bad = bool(mode & mask)
        checks.append(mk("perm." + path.strip("/").replace("/", "_"), "Permissions on %s" % path, category,
                         bad_status if bad else PASS, weight,
                         "Mode is %s (%s)." % (oct(mode), note),
                         "Run: chmod %s %s" % ("640" if path in ("/etc/shadow", "/etc/gshadow") else "644", path) if bad else ""))

    root_mode = host.mode("/root")
    if root_mode is not None:
        loose = bool(root_mode & 0o077)
        checks.append(mk("perm.root_home", "Permissions on /root", category, WARN if loose else PASS, 2,
                         "Mode of /root is %s." % oct(root_mode),
                         "Run: chmod 700 /root" if loose else ""))

    ww = world_writable_scan(host, ("/etc", "/usr/local/bin", "/usr/local/sbin", "/usr/local/etc"))
    checks.append(mk("perm.world_writable", "No world-writable files in system directories", category,
                     FAIL if ww else PASS, 4,
                     "World-writable files: %s" % (", ".join(ww) if ww else "none found in /etc and /usr/local"),
                     "Run: chmod o-w <file> for each listed file, and check whether the content is trusted." if ww else "",
                     ww))

    suid = []
    for directory in ("/tmp", "/var/tmp", "/dev/shm"):
        base = host.path(directory)
        if not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            full = os.path.join(base, name)
            try:
                info = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                suid.append((full[len(host.root):] if host.root else full))
    checks.append(mk("perm.suid_in_tmp", "No setuid files in temporary directories", category,
                     FAIL if suid else PASS, 5,
                     "Setuid/setgid files in /tmp, /var/tmp or /dev/shm: %s" % (", ".join(suid) or "none"),
                     "Remove these files and investigate how they got there." if suid else "", suid))

    docker_mode = host.mode("/var/run/docker.sock") or host.mode("/run/docker.sock")
    if docker_mode is not None:
        open_sock = bool(docker_mode & 0o006)
        checks.append(mk("perm.docker_socket", "Docker socket permissions", category, FAIL if open_sock else PASS, 5,
                         "Mode of the Docker socket is %s: write access to it is root equivalent." % oct(docker_mode),
                         "Run: chmod 660 /var/run/docker.sock and keep the docker group limited." if open_sock else ""))
    return checks


# --------------------------------------------------------------------------
# Kernel network settings
# --------------------------------------------------------------------------

SYSCTL_CHECKS = (
    ("kernel.randomize_va_space", "2", 2, "Address space layout randomisation", "Set kernel.randomize_va_space=2."),
    ("kernel.dmesg_restrict", "1", 1, "Kernel log readable by unprivileged users", "Set kernel.dmesg_restrict=1."),
    ("kernel.kptr_restrict", "1", 1, "Kernel pointer addresses hidden", "Set kernel.kptr_restrict=1."),
    ("net.ipv4.conf.all.rp_filter", "1", 2, "Reverse path filtering", "Set net.ipv4.conf.all.rp_filter=1."),
    ("net.ipv4.conf.all.accept_redirects", "0", 2, "ICMP redirects accepted", "Set net.ipv4.conf.all.accept_redirects=0."),
    ("net.ipv4.conf.all.send_redirects", "0", 1, "ICMP redirects sent", "Set net.ipv4.conf.all.send_redirects=0."),
    ("net.ipv4.conf.all.accept_source_route", "0", 1, "Source-routed packets accepted", "Set net.ipv4.conf.all.accept_source_route=0."),
    ("net.ipv4.tcp_syncookies", "1", 2, "SYN cookies", "Set net.ipv4.tcp_syncookies=1."),
    ("net.ipv4.ip_forward", "0", 1, "IP forwarding", "Set net.ipv4.ip_forward=0 unless this host is a router."),
    ("fs.protected_hardlinks", "1", 1, "Hardlink protection", "Set fs.protected_hardlinks=1."),
    ("fs.protected_symlinks", "1", 1, "Symlink protection", "Set fs.protected_symlinks=1."),
)


def check_kernel(host: Host) -> List[Check]:
    category = "Kernel"
    checks: List[Check] = []
    values = {key: host.sysctl(key) for key, _, _, _, _ in SYSCTL_CHECKS}
    if not any(value is not None for value in values.values()):
        return [mk("kernel.sysctl", "Kernel settings readable", category, UNKNOWN, 3,
                   "/proc/sys is not available on this target, so kernel settings were skipped.",
                   "Run the audit on the host itself, or with /proc mounted for the target.")]
    for key, expected, weight, title, fix in SYSCTL_CHECKS:
        actual = values.get(key)
        if actual is None:
            continue
        ok = actual.split()[0] == expected if actual.split() else False
        checks.append(mk(key, title, category, PASS if ok else WARN, weight,
                         "%s = %s (expected %s)" % (key, actual, expected),
                         "" if ok else fix + " Persist it in /etc/sysctl.d/99-hardening.conf and run sysctl --system."))
    return checks


# --------------------------------------------------------------------------
# Exposed network services
# --------------------------------------------------------------------------

RISKY_PORTS = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 111: "rpcbind", 1433: "MS SQL", 2375: "Docker API",
    3306: "MySQL/MariaDB", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    9042: "Cassandra", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}


def parse_listeners(host: Host) -> List[Dict[str, object]]:
    listeners: List[Dict[str, object]] = []
    for name in ("tcp", "tcp6", "udp", "udp6"):
        text = host.read("/proc/net/" + name, limit=1_000_000)
        if not text:
            continue
        for line in text.splitlines()[1:]:
            fields = line.split()
            if len(fields) < 4:
                continue
            local, state = fields[1], fields[3]
            if name.startswith("tcp") and state != "0A":
                continue
            if name.startswith("udp") and state not in ("07", "0A"):
                continue
            address, _, port_hex = local.partition(":")
            try:
                port = int(port_hex, 16)
            except ValueError:
                continue
            listeners.append({
                "proto": name,
                "port": port,
                "address": decode_proc_address(address),
                "exposed": decode_proc_address(address) not in ("127.0.0.1", "::1"),
            })
    return listeners


def decode_proc_address(value: str) -> str:
    if len(value) == 8:
        octets = [value[i : i + 2] for i in range(0, 8, 2)][::-1]
        return ".".join(str(int(octet, 16)) for octet in octets)
    if len(value) == 32:
        groups = [value[i : i + 8] for i in range(0, 32, 8)]
        parts = []
        for group in groups:
            octets = [group[i : i + 2] for i in range(0, 8, 2)][::-1]
            parts.append("".join(octets))
        text = ":".join(parts)
        if text == "00000000:00000000:00000000:00000001":
            return "::1"
        if not text.replace(":", "").strip("0"):
            return "::"
        return text
    return value


def check_network(host: Host) -> List[Check]:
    category = "Network"
    listeners = parse_listeners(host)
    if not listeners:
        return [mk("net.listeners", "Listening services readable", category, UNKNOWN, 2,
                   "/proc/net is not available on this target, so listening services were skipped.")]
    exposed = [row for row in listeners if row["exposed"]]
    risky = [row for row in exposed if int(row["port"]) in RISKY_PORTS]
    described = ", ".join("%s/%s" % (RISKY_PORTS[int(row["port"])], row["port"]) for row in risky)
    checks = [
        mk("net.risky_exposed", "Database and remote-access services not exposed", category,
           FAIL if risky else PASS, 4,
           "Risky services listening on all interfaces: %s" % (described or "none"),
           "Bind these services to 127.0.0.1, or firewall the port to known addresses." if risky else "",
           [str(row["port"]) for row in risky]),
        mk("net.public_listeners", "Inventory of listening services", category, INFO, 0,
           "Listening on all interfaces: %s" % (", ".join("%s/%s" % (row["proto"], row["port"]) for row in exposed) or "none"),
           "Review every exposed port; close anything that is not required."),
    ]
    return checks


# --------------------------------------------------------------------------
# Firewall, updates, logging, services, cron
# --------------------------------------------------------------------------

def check_firewall(host: Host) -> List[Check]:
    category = "Firewall"
    evidence: List[str] = []
    active = False
    decided = False

    code, out = host.run(("ufw", "status"))
    if code == 0 and "status:" in out.lower():
        decided = True
        if "inactive" in out.lower():
            evidence.append("ufw reports inactive")
        else:
            active = True
            evidence.append("ufw is active")

    if not active:
        code, out = host.run(("firewall-cmd", "--state"))
        if code == 0:
            decided = True
            if "running" in out:
                active = True
                evidence.append("firewalld is running")
            else:
                evidence.append("firewalld is not running")

    if not active:
        code, out = host.run(("nft", "list", "ruleset"))
        if code == 0 and "chain" in out:
            active = True
            decided = True
            evidence.append("nftables has a ruleset loaded")

    if not active:
        code, out = host.run(("iptables-save",))
        if code == 0 and re.search(r"(?m)^\s*-A ", out):
            active = True
            decided = True
            evidence.append("iptables has rules loaded")

    if not decided:
        return [mk("fw.active", "Host firewall active", category, UNKNOWN, 4,
                   "Could not determine the firewall state (no readable ufw, firewalld, nftables or iptables state).",
                   "Run as root, or confirm the firewall manually with 'ufw status' or 'nft list ruleset'.")]

    return [mk("fw.active", "Host firewall active", category, PASS if active else FAIL, 4,
               "; ".join(evidence) or "no firewall detected",
               "" if active else "Enable a default-deny firewall (for example 'ufw default deny incoming' then 'ufw enable').",
               evidence)]


def installed_packages(host: Host) -> set:
    text = host.read("/var/lib/dpkg/status", limit=40_000_000)
    installed = set()
    if not text:
        return installed
    name = None
    ok = False
    for line in text.splitlines():
        if line.startswith("Package: "):
            name = line[9:].strip()
            ok = False
        elif line.startswith("Status: "):
            ok = "install ok installed" in line
        elif not line.strip():
            if name and ok:
                installed.add(name)
            name, ok = None, False
    if name and ok:
        installed.add(name)
    return installed


def check_updates(host: Host) -> List[Check]:
    category = "Updates"
    checks: List[Check] = []
    reboot = host.exists("/var/run/reboot-required")
    checks.append(mk("updates.reboot_required", "No pending reboot for updates", category,
                     WARN if reboot else PASS, 2,
                     "A reboot is required to finish installing updates." if reboot else "No reboot pending.",
                     "Schedule a reboot: kernel and library updates are only active after it." if reboot else ""))

    auto = ""
    for path in ("/etc/apt/apt.conf.d/20auto-upgrades", "/etc/apt/apt.conf.d/10periodic"):
        text = host.read(path)
        if text:
            auto += text
    unattended = bool(re.search(r'Unattended-Upgrade\s+"1"', auto)) or host.exists("/etc/apt/apt.conf.d/50unattended-upgrades")
    dnf_auto = host.exists("/etc/dnf/automatic.conf") or host.exists("/etc/systemd/system/timers.target.wants/dnf-automatic.timer")
    if unattended or dnf_auto:
        checks.append(mk("updates.auto_updates", "Automatic security updates", category, PASS, 2,
                         "Automatic updates are configured."))
    else:
        checks.append(mk("updates.auto_updates", "Automatic security updates", category, WARN, 2,
                         "No automatic update configuration found.",
                         "Install and enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family)."))

    stamp = None
    for path in ("/var/lib/apt/periodic/update-success-stamp", "/var/cache/dnf/last_makecache"):
        info = host.stat(path)
        if info is not None:
            stamp = info.st_mtime
            break
    if stamp:
        age_days = (datetime.now().timestamp() - stamp) / 86400.0
        checks.append(mk("updates.last_refresh", "Package list refreshed recently", category,
                         PASS if age_days <= 14 else WARN, 1,
                         "Package lists were last refreshed %.1f days ago." % age_days,
                         "" if age_days <= 14 else "Refresh the package lists and apply pending updates."))
    return checks


def check_logging(host: Host) -> List[Check]:
    category = "Logging"
    checks: List[Check] = []
    persistent = host.isdir("/var/log/journal")
    checks.append(mk("log.persistent_journal", "Journal persists across reboots", category,
                     PASS if persistent else WARN, 2,
                     "/var/log/journal exists, so the journal survives a reboot." if persistent
                     else "The journal is stored in memory only and is lost on reboot.",
                     "" if persistent else "Run: mkdir -p /var/log/journal && systemctl restart systemd-journald"))

    code, out = host.run(("systemctl", "is-active", "auditd"))
    auditd_enabled = code == 0 and out.strip() == "active"
    auditd_present = host.exists("/etc/systemd/system/multi-user.target.wants/auditd.service") or host.exists("/usr/sbin/auditd")
    checks.append(mk("log.auditd", "System audit daemon running", category,
                     PASS if auditd_enabled else (WARN if auditd_present else WARN), 2,
                     "auditd is %s." % ("active" if auditd_enabled else ("installed but not active" if auditd_present else "not installed")),
                     "" if auditd_enabled else "Install and enable auditd so privileged actions are recorded."))

    rsyslog = host.exists("/etc/rsyslog.conf") or host.exists("/etc/syslog-ng/syslog-ng.conf")
    checks.append(mk("log.syslog", "Local syslog service configured", category, INFO if rsyslog else WARN, 1,
                     "A syslog daemon is configured." if rsyslog else "No rsyslog or syslog-ng configuration found.",
                     "" if rsyslog else "Keep a local syslog service, or forward the journal to a log server."))

    auth = host.exists("/var/log/auth.log") or host.exists("/var/log/secure")
    checks.append(mk("log.auth_log", "Authentication log present", category, INFO if auth else WARN, 1,
                     "An authentication log is present." if auth else "No /var/log/auth.log or /var/log/secure found.",
                     "" if auth else "Enable auth logging so logins can be reviewed (Tito LogEye reads these files)."))
    return checks


RISKY_PACKAGES = {
    "telnetd": "Telnet server (plaintext passwords)",
    "rsh-server": "rsh server (plaintext, no authentication)",
    "tftpd-hpa": "TFTP server (no authentication)",
    "tftpd": "TFTP server (no authentication)",
    "xinetd": "inetd super-server",
    "vsftpd": "FTP server (plaintext)",
    "proftpd-basic": "FTP server (plaintext)",
}


def check_services(host: Host) -> List[Check]:
    category = "Services"
    checks: List[Check] = []
    packages = installed_packages(host)
    risky = ["%s (%s)" % (name, RISKY_PACKAGES[name]) for name in RISKY_PACKAGES if name in packages]
    if packages:
        checks.append(mk("svc.risky_packages", "No legacy plaintext services installed", category,
                         FAIL if risky else PASS, 3,
                         "Installed: %s" % (", ".join(risky) if risky else "no legacy plaintext services found"),
                         "Remove these packages and use their encrypted equivalents (ssh, sftp)." if risky else "",
                         risky))
    else:
        checks.append(mk("svc.risky_packages", "No legacy plaintext services installed", category, UNKNOWN, 3,
                         "The package database is not readable on this target, so installed packages were not reviewed.",
                         "Run as root to include the package inventory."))

    fail2ban = host.exists("/etc/fail2ban") or "fail2ban" in packages
    checks.append(mk("svc.fail2ban", "Login rate limiting in place", category,
                     PASS if fail2ban else WARN, 2,
                     "fail2ban is %s." % ("configured" if fail2ban else "not found"),
                     "" if fail2ban else "Install fail2ban (or sshguard) so repeated failed logins are blocked."))

    selinux_enforce = host.read("/sys/fs/selinux/enforce", limit=16)
    apparmor = host.read("/sys/module/apparmor/parameters/enabled", limit=16)
    apparmor_on = (apparmor or "").strip().upper().startswith("Y")
    selinux_on = (selinux_enforce or "").strip() == "1"
    if selinux_enforce is not None or apparmor is not None:
        checks.append(mk("svc.mac", "Mandatory access control enabled", category,
                         PASS if (selinux_on or apparmor_on) else WARN, 3,
                         "SELinux enforcing: %s; AppArmor enabled: %s." % ("yes" if selinux_on else "no",
                                                                            "yes" if apparmor_on else "no"),
                         "" if (selinux_on or apparmor_on) else "Enable AppArmor or SELinux so a compromised service is contained."))
    else:
        checks.append(mk("svc.mac", "Mandatory access control enabled", category, UNKNOWN, 3,
                         "SELinux and AppArmor state could not be read on this target."))

    code, out = host.run(("timedatectl", "show"))
    synced = "NTPSynchronized=yes" in out
    timesync = synced or host.exists("/run/systemd/timesync/synchronized") or host.exists("/var/lib/chrony/drift")
    checks.append(mk("svc.time_sync", "Clock synchronised", category, PASS if timesync else WARN, 1,
                     "Time synchronisation is %s." % ("active" if timesync else "not detected"),
                     "" if timesync else "Enable systemd-timesyncd or chrony: log timestamps are evidence."))
    return checks


def check_cron(host: Host) -> List[Check]:
    category = "Scheduled tasks"
    checks: List[Check] = []
    writable: List[str] = []
    for root in ("/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron"):
        base = host.path(root)
        if not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            full = os.path.join(base, name)
            try:
                info = os.lstat(full)
            except OSError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_mode & (stat.S_IWOTH | stat.S_IWGRP):
                writable.append(full[len(host.root):] if host.root else full)
    checks.append(mk("cron.world_writable", "Scheduled tasks are not writable by others", category,
                     FAIL if writable else PASS, 4,
                     "Group- or world-writable cron entries: %s" % (", ".join(writable) or "none"),
                     "Run: chmod go-w <file> on each listed entry. A writable cron file is code execution as root."
                     if writable else "", writable))

    user_crons = []
    base = host.path("/var/spool/cron/crontabs")
    if os.path.isdir(base):
        user_crons = [name for name in os.listdir(base) if name != "root"]
    checks.append(mk("cron.user_crontabs", "User crontabs", category, INFO, 0,
                     "Non-root user crontabs: %s" % (", ".join(user_crons) or "none"),
                     "Review each user crontab for tasks that should not run."))
    return checks


# --------------------------------------------------------------------------
# Scoring and reporting
# --------------------------------------------------------------------------

def score_checks(checks: Sequence[Check]) -> Optional[int]:
    counted = [check for check in checks if check.counts_for_score and check.weight > 0]
    total = sum(check.weight for check in counted)
    if not total:
        return None
    earned = sum(check.weight * CREDIT[check.status] for check in counted)
    return int(round(100.0 * earned / total))


def grade_for(score: Optional[int]) -> str:
    if score is None:
        return "n/a"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def status_counts(checks: Sequence[Check]) -> Dict[str, int]:
    counts = {PASS: 0, WARN: 0, FAIL: 0, INFO: 0, UNKNOWN: 0}
    for check in checks:
        counts[check.status] = counts.get(check.status, 0) + 1
    return counts


def ordered(checks: Sequence[Check]) -> List[Check]:
    """Sort checks (objects or report dicts) so failures come first."""
    def key(item):
        if isinstance(item, dict):
            return (STATUS_ORDER.get(str(item.get("status")), 9), str(item.get("category")), str(item.get("id")))
        return (STATUS_ORDER.get(item.status, 9), item.category, item.id)
    return sorted(checks, key=key)


def categories_summary(checks: Sequence[Check]) -> List[Dict[str, object]]:
    names: List[str] = []
    for check in checks:
        if check.category not in names:
            names.append(check.category)
    rows = []
    for name in names:
        group = [check for check in checks if check.category == name]
        counts = status_counts(group)
        rows.append({
            "name": name,
            "score": score_checks(group),
            "fail": counts[FAIL],
            "warn": counts[WARN],
            "pass": counts[PASS],
            "info": counts[INFO],
            "unknown": counts[UNKNOWN],
        })
    return rows


def os_name(host: Host) -> str:
    text = host.read("/etc/os-release") or ""
    match = re.search(r'(?m)^PRETTY_NAME="?([^"\n]+)"?', text)
    if match:
        return match.group(1).strip()
    text = host.read("/etc/redhat-release") or ""
    return text.strip() or "unknown"


def kernel_release(host: Host) -> str:
    text = host.read("/proc/sys/kernel/osrelease")
    return (text or platform.release() or "unknown").strip()


def render_text(report: Dict[str, object]) -> str:
    out: List[str] = []
    counts = report["summary"]
    out.append("Tito Hardening %s" % report["version"])
    out.append("Host: %s  (%s, kernel %s)" % (report["host"], report["os"], report["kernel"]))
    out.append("Target: %s   Generated: %s" % (report["target"], report["generated_at"]))
    score = report["score"]
    out.append("")
    out.append("Score: %s/100   Grade %s" % (score if score is not None else "n/a", report["grade"]))
    out.append("FAIL %d   WARN %d   PASS %d   INFO %d   UNKNOWN %d"
               % (counts[FAIL], counts[WARN], counts[PASS], counts[INFO], counts[UNKNOWN]))
    if not report["commands_used"]:
        out.append("Read-only commands were not used (--no-commands or a filesystem target).")
    out.append("")
    for category in report["categories"]:
        out.append("%s - score %s" % (category["name"], category["score"] if category["score"] is not None else "n/a"))
    out.append("")
    for check in ordered(report["checks"]):
        if check["status"] in (PASS, INFO):
            continue
        out.append("%-7s [%s] %s" % (check["status"].upper(), check["id"], check["title"]))
        out.append("        %s" % check["detail"])
        if check["remediation"]:
            out.append("        fix: %s" % check["remediation"])
        out.append("")
    out.append("Read-only audit: no configuration was changed and nothing was installed.")
    return "\n".join(out)


def render_markdown(report: Dict[str, object]) -> str:
    counts = report["summary"]
    out: List[str] = []
    out.append("# %s" % (report.get("title") or "Linux server hardening review"))
    out.append("")
    if report.get("client"):
        out.append("**Client:** %s  " % report["client"])
    out.append("**Host:** %s (%s, kernel %s)  " % (report["host"], report["os"], report["kernel"]))
    out.append("**Generated:** %s  " % report["generated_at"])
    out.append("**Tool:** Tito Hardening %s" % report["version"])
    out.append("")
    out.append("## Score")
    out.append("")
    out.append("| Score | Grade | Fail | Warn | Pass | Info | Not checked |")
    out.append("| --- | --- | --- | --- | --- | --- | --- |")
    out.append("| %s/100 | %s | %d | %d | %d | %d | %d |"
               % (report["score"] if report["score"] is not None else "n/a", report["grade"],
                  counts[FAIL], counts[WARN], counts[PASS], counts[INFO], counts[UNKNOWN]))
    out.append("")
    out.append("| Area | Score | Fail | Warn | Pass |")
    out.append("| --- | --- | --- | --- | --- |")
    for category in report["categories"]:
        out.append("| %s | %s | %d | %d | %d |"
                   % (category["name"], category["score"] if category["score"] is not None else "n/a",
                      category["fail"], category["warn"], category["pass"]))
    out.append("")
    out.append("## What to fix first")
    out.append("")
    findings = [check for check in ordered(report["checks"]) if check["status"] in (FAIL, WARN)]
    if not findings:
        out.append("No failing or warning checks were found on this host.")
        out.append("")
    for index, check in enumerate(findings, 1):
        out.append("### %d. %s - %s" % (index, check["status"].upper(), check["title"]))
        out.append("")
        out.append(check["detail"])
        out.append("")
        if check["evidence"]:
            out.append("Evidence: `%s`" % "`, `".join(str(item) for item in check["evidence"][:6]))
            out.append("")
        if check["remediation"]:
            out.append("**Fix:** %s" % check["remediation"])
            out.append("")
    out.append("## Every check")
    out.append("")
    for category in report["categories"]:
        out.append("### %s" % category["name"])
        out.append("")
        out.append("| Check | Status | Detail |")
        out.append("| --- | --- | --- |")
        for check in report["checks"]:
            if check["category"] != category["name"]:
                continue
            detail = str(check["detail"]).replace("|", "\\|")
            out.append("| %s | %s | %s |" % (check["title"], check["status"].upper(), detail[:400]))
        out.append("")
    if counts[UNKNOWN]:
        out.append("## Not checked")
        out.append("")
        out.append("These checks could not run on the target and are excluded from the score:")
        out.append("")
        for check in report["checks"]:
            if check["status"] == UNKNOWN:
                out.append("- **%s**: %s" % (check["title"], check["detail"]))
        out.append("")
    out.append("## Method and limits")
    out.append("")
    out.append("- Read-only: configuration files were read, nothing was written, installed or restarted.")
    if report["commands_used"]:
        out.append("- Read-only commands used: %s." % ", ".join(report["commands_used"]))
    else:
        out.append("- No commands were run against this target.")
    out.append("- The score weights each check by impact; checks that could not run are excluded rather than assumed to pass.")
    out.append("- A high score is not proof of a secure host. It means the reviewed settings matched this checklist.")
    out.append("")
    return "\n".join(out)


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

CHECKS = (
    ("ssh", "SSH", check_ssh),
    ("accounts", "Accounts", check_accounts),
    ("sudo", "Sudo", check_sudo),
    ("permissions", "File permissions", check_permissions),
    ("kernel", "Kernel", check_kernel),
    ("network", "Network", check_network),
    ("firewall", "Firewall", check_firewall),
    ("updates", "Updates", check_updates),
    ("logging", "Logging", check_logging),
    ("services", "Services", check_services),
    ("cron", "Scheduled tasks", check_cron),
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hardening",
        description="Read-only Linux hardening audit with a score, findings and the exact fix for each.",
    )
    parser.add_argument("--root", default="/", help="filesystem root to audit (default /, or a mounted copy)")
    parser.add_argument("--no-commands", action="store_true", help="do not run any command, file checks only")
    parser.add_argument("--only", action="append", default=[], help="run only these groups, repeatable: %s"
                        % ", ".join(name for name, _, _ in CHECKS))
    parser.add_argument("--client", help="client name shown in the Markdown report")
    parser.add_argument("--title", default="Linux server hardening review", help="report title")
    parser.add_argument("--json", dest="json_path", help="write the full report as JSON to this path")
    parser.add_argument("--markdown", dest="markdown_path", help="write a client-ready Markdown report to this path")
    parser.add_argument("--fail-under", type=int, default=None, help="exit with status 2 if the score is below this")
    parser.add_argument("--list-checks", action="store_true", help="print the check groups and exit")
    parser.add_argument("--version", action="version", version="Tito Hardening %s" % VERSION)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.list_checks:
        for name, title, _ in CHECKS:
            print("%-12s %s" % (name, title))
        return 0

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print("hardening: %s is not a directory" % root, file=sys.stderr)
        return 1

    host = Host(root, allow_commands=not args.no_commands)
    wanted = {name.lower() for name in args.only}
    checks: List[Check] = []
    for name, _, runner in CHECKS:
        if wanted and name not in wanted:
            continue
        checks.extend(runner(host))

    if not checks:
        print("hardening: no checks ran (unknown --only value?)", file=sys.stderr)
        return 1

    score = score_checks(checks)
    counts = status_counts(checks)
    commands_used = sorted({key[0] for key in host._commands if host._commands[key][0] != 127})
    report = {
        "tool": "Tito Hardening",
        "version": VERSION,
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "host": socket.gethostname(),
        "os": os_name(host),
        "kernel": kernel_release(host),
        "target": root,
        "client": args.client or "",
        "title": args.title,
        "score": score,
        "grade": grade_for(score),
        "summary": counts,
        "categories": categories_summary(checks),
        "checks": [check.__dict__ for check in checks],
        "commands_used": commands_used,
        "read_only": True,
    }

    print(render_text(report))

    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
        print("\nJSON report written to %s" % args.json_path)
    if args.markdown_path:
        with open(args.markdown_path, "w", encoding="utf-8") as handle:
            handle.write(render_markdown(report))
            handle.write("\n")
        print("Markdown report written to %s" % args.markdown_path)

    if args.fail_under is not None and score is not None and score < args.fail_under:
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # pragma: no cover
        sys.exit(0)
