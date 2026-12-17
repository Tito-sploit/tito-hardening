# Tito Hardening

Read-only hardening audit for Linux servers. One command reads the host's configuration and gives you a score, a list of what is wrong, and the exact command that fixes each item.

53 checks across eleven areas: SSH, accounts, sudo, file permissions, kernel network settings, exposed services, firewall, updates, logging, services and scheduled tasks.

```
$ sudo python3 hardening.py --markdown review.md --json review.json

Tito Hardening 1.0.0
Host: web01  (Ubuntu 22.04.5 LTS, kernel 5.15.0-105-generic)
Target: /   Generated: 2026-12-10T09:12:44+02:00

Score: 62/100   Grade D
FAIL 6   WARN 14   PASS 29   INFO 4   UNKNOWN 0

SSH - score 58
Accounts - score 78
Sudo - score 100
...

FAIL    [ssh.permit_root_login] Direct root login over SSH
        PermitRootLogin is yes: root can sign in over SSH directly.
        fix: Set 'PermitRootLogin no' (or prohibit-password) in /etc/ssh/sshd_config and reload sshd.

FAIL    [acct.uid_zero] Only root has UID 0
        Accounts with UID 0: backdoor
        fix: Remove UID 0 from any other account; it is a second root login.

FAIL    [net.risky_exposed] Database and remote-access services not exposed
        Risky services listening on all interfaces: MySQL/MariaDB/3306
        fix: Bind these services to 127.0.0.1, or firewall the port to known addresses.
```

## What it checks

| Area | Checks |
| --- | --- |
| SSH | PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, MaxAuthTries, LoginGraceTime, X11Forwarding, AllowTcpForwarding, ClientAliveInterval, port, AllowUsers/AllowGroups. Reads `Include`d files and uses the first value, the way sshd does. |
| Accounts | Extra UID 0 accounts, empty password fields in `/etc/shadow`, service accounts with login shells, password expiry, `PASS_MAX_DAYS`, root's `authorized_keys` permissions. |
| Sudo | `NOPASSWD` rules, unrestricted `ALL=(ALL) ALL` grants, `/etc/sudoers` permissions. |
| File permissions | `/etc/shadow`, `/etc/passwd`, `/etc/group`, `/etc/gshadow`, `sshd_config`, `crontab`, `/root`, world-writable files in `/etc` and `/usr/local`, setuid files in temporary directories, the Docker socket. |
| Kernel | ASLR, dmesg and kptr restrictions, rp_filter, ICMP redirects, source routing, SYN cookies, IP forwarding, hardlink and symlink protection. |
| Network | Every listening socket from `/proc/net`, with a hard failure for databases, Redis, VNC, Telnet, FTP and the Docker API bound to all interfaces. |
| Firewall | ufw, firewalld, nftables and iptables state. |
| Updates | Pending reboot, unattended-upgrades or dnf-automatic, age of the package lists. |
| Logging | Persistent journal, auditd, local syslog, presence of an authentication log. |
| Services | Legacy plaintext services (telnetd, rsh, tftp, FTP, xinetd), fail2ban, SELinux/AppArmor, clock synchronisation. |
| Scheduled tasks | Group- or world-writable cron entries, non-root crontabs. |

## Install

Nothing to install. One file, Python 3.8 or newer, standard library only.

```bash
git clone https://github.com/Tito-sploit/tito-hardening.git
cd tito-hardening
sudo python3 hardening.py
```

Run it as root for the full picture: `/etc/shadow`, `/etc/sudoers`, the firewall state and the listening sockets of other users are not readable otherwise. Anything that cannot be read is reported as **not checked** rather than quietly passing, and it is excluded from the score.

## Reading the score

Each check carries a weight from 1 to 5 based on impact. A pass earns full credit, a warning earns half, a failure earns none. Checks that could not run are excluded from both sides of the sum, so a host you could not read fully does not get a free pass.

| Score | Grade |
| --- | --- |
| 90-100 | A |
| 80-89 | B |
| 70-79 | C |
| 60-69 | D |
| below 60 | F |

The score is a summary of this checklist, not a verdict on the host. A 100 means these settings matched the checklist; it does not mean nobody can break in.

## Use

```bash
# plain text to the terminal
sudo python3 hardening.py

# client report
sudo python3 hardening.py --client "Acme Ltd" --markdown review.md --json review.json

# one area only
sudo python3 hardening.py --only ssh --only accounts

# gate a build or a deploy step
sudo python3 hardening.py --fail-under 80

# audit a mounted disk or a container root without running anything
python3 hardening.py --root /mnt/backup --no-commands
```

`--root` audits a filesystem copy instead of the running host, which is useful for a mounted image or a container root. With `--root` the tool never runs commands, because the running kernel would answer for the wrong machine.

### Try it on a demo host

`examples/build_demo_target.py` builds a small fake filesystem that looks like a badly configured Debian server, so you can see a full report without touching a real machine:

```bash
python3 examples/build_demo_target.py /tmp/demo-root
python3 hardening.py --root /tmp/demo-root --no-commands --markdown examples/report.md
```

That produces the 53/100 Grade F report committed at `examples/report.md`.

## Read-only, and nothing else

The audit reads files and runs a small fixed set of read-only queries. It never writes a configuration file, never installs a package, never restarts a service. The complete list of commands it may run:

```
systemctl is-active …      systemctl is-enabled …
ufw status                 firewall-cmd --state
nft list ruleset           iptables-save
ss -H                      timedatectl show
getenforce                 aa-status          sestatus
```

No shell, no pipes, a ten second timeout per command, and `--no-commands` turns all of them off. Everything else comes from files: `/etc`, `/proc/sys`, `/proc/net`, the package database.

## Limits

- It is a checklist, not a penetration test. It does not look for application bugs, weak passwords or exploitable versions.
- Package checks read the Debian package database; on the RHEL family the installed-package check reports **not checked** instead of guessing.
- Inside a container, several sysctls and the firewall belong to the host, so those results describe the container's view.
- A finding is a starting point: confirm it in context before changing a production host.

## Authorised use only

Run this against hosts you own or have written permission to audit. Scanning or auditing someone else's server without permission is not a security review.

## License

MIT. See [LICENSE](LICENSE).
