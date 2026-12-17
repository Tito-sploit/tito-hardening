# Linux server hardening review

**Client:** Demo Client  
**Host:** modal (Debian GNU/Linux 12 (bookworm), kernel 6.1.0-18-amd64)  
**Generated:** 2026-12-17T14:56:45+02:00  
**Tool:** Tito Hardening 1.0.0

## Score

| Score | Grade | Fail | Warn | Pass | Info | Not checked |
| --- | --- | --- | --- | --- | --- | --- |
| 53/100 | F | 8 | 21 | 16 | 6 | 2 |

| Area | Score | Fail | Warn | Pass |
| --- | --- | --- | --- | --- |
| SSH | 50 | 1 | 6 | 1 |
| Accounts | 19 | 2 | 3 | 0 |
| Sudo | 79 | 0 | 1 | 1 |
| File permissions | 68 | 2 | 1 | 6 |
| Kernel | 80 | 0 | 5 | 6 |
| Network | 0 | 1 | 0 | 0 |
| Firewall | n/a | 0 | 0 | 0 |
| Updates | 75 | 0 | 1 | 1 |
| Logging | 70 | 0 | 2 | 1 |
| Services | 25 | 1 | 2 | 0 |
| Scheduled tasks | 0 | 1 | 0 | 0 |

## What to fix first

### 1. FAIL - No account with an empty password

Accounts with an empty password: backdoor

Evidence: `backdoor`

**Fix:** Lock these accounts with 'passwd -l <user>' or set a password immediately.

### 2. FAIL - Only root has UID 0

Accounts with UID 0: backdoor

**Fix:** Remove UID 0 from any other account; it is a second root login.

### 3. FAIL - No setuid files in temporary directories

Setuid/setgid files in /tmp, /var/tmp or /dev/shm: /tmp/evil

Evidence: `/tmp/evil`

**Fix:** Remove these files and investigate how they got there.

### 4. FAIL - No world-writable files in system directories

World-writable files: /etc/cron.d/backdoor

Evidence: `/etc/cron.d/backdoor`

**Fix:** Run: chmod o-w <file> for each listed file, and check whether the content is trusted.

### 5. FAIL - Database and remote-access services not exposed

Risky services listening on all interfaces: MySQL/MariaDB/3306

Evidence: `3306`

**Fix:** Bind these services to 127.0.0.1, or firewall the port to known addresses.

### 6. FAIL - Direct root login over SSH

PermitRootLogin is yes: root can sign in over SSH directly.

Evidence: `PermitRootLogin yes`

**Fix:** Set 'PermitRootLogin no' (or prohibit-password) in /etc/ssh/sshd_config and reload sshd.

### 7. FAIL - Scheduled tasks are not writable by others

Group- or world-writable cron entries: /etc/cron.d/backdoor

Evidence: `/etc/cron.d/backdoor`

**Fix:** Run: chmod go-w <file> on each listed entry. A writable cron file is code execution as root.

### 8. FAIL - No legacy plaintext services installed

Installed: telnetd (Telnet server (plaintext passwords))

Evidence: `telnetd (Telnet server (plaintext passwords))`

**Fix:** Remove these packages and use their encrypted equivalents (ssh, sftp).

### 9. WARN - Password policy in login.defs

PASS_MAX_DAYS is 99999.

**Fix:** Set PASS_MAX_DAYS to 365 or less in /etc/login.defs.

### 10. WARN - Password expiry configured

Accounts whose password never expires: root

**Fix:** Set PASS_MAX_DAYS 365 (or your policy) in /etc/login.defs and run chage for existing accounts.

### 11. WARN - System accounts cannot log in

System accounts with a login shell: backdoor

**Fix:** Set the shell of service accounts to /usr/sbin/nologin.

### 12. WARN - Permissions on /root

Mode of /root is 0o755.

**Fix:** Run: chmod 700 /root

### 13. WARN - Hardlink protection

fs.protected_hardlinks = 0 (expected 1)

**Fix:** Set fs.protected_hardlinks=1. Persist it in /etc/sysctl.d/99-hardening.conf and run sysctl --system.

### 14. WARN - Symlink protection

fs.protected_symlinks = 0 (expected 1)

**Fix:** Set fs.protected_symlinks=1. Persist it in /etc/sysctl.d/99-hardening.conf and run sysctl --system.

### 15. WARN - Kernel log readable by unprivileged users

kernel.dmesg_restrict = 0 (expected 1)

**Fix:** Set kernel.dmesg_restrict=1. Persist it in /etc/sysctl.d/99-hardening.conf and run sysctl --system.

### 16. WARN - Kernel pointer addresses hidden

kernel.kptr_restrict = 0 (expected 1)

**Fix:** Set kernel.kptr_restrict=1. Persist it in /etc/sysctl.d/99-hardening.conf and run sysctl --system.

### 17. WARN - ICMP redirects accepted

net.ipv4.conf.all.accept_redirects = 1 (expected 0)

**Fix:** Set net.ipv4.conf.all.accept_redirects=0. Persist it in /etc/sysctl.d/99-hardening.conf and run sysctl --system.

### 18. WARN - System audit daemon running

auditd is not installed.

**Fix:** Install and enable auditd so privileged actions are recorded.

### 19. WARN - Local syslog service configured

No rsyslog or syslog-ng configuration found.

**Fix:** Keep a local syslog service, or forward the journal to a log server.

### 20. WARN - TCP forwarding over SSH

AllowTcpForwarding is yes.

**Fix:** Set 'AllowTcpForwarding no' if users do not need tunnelling.

### 21. WARN - Idle SSH sessions time out

ClientAliveInterval is 0 seconds.

**Fix:** Set ClientAliveInterval 300 and ClientAliveCountMax 2 to drop idle sessions.

### 22. WARN - Login grace time

LoginGraceTime is 120 seconds.

**Fix:** Set LoginGraceTime to 30 or 60 seconds.

### 23. WARN - Authentication attempts per connection

MaxAuthTries is 6.

**Fix:** Lower MaxAuthTries to 3 or 4 to slow password guessing.

### 24. WARN - Password authentication over SSH

PasswordAuthentication is yes: every account can be attacked by password guessing.

Evidence: `PasswordAuthentication yes`

**Fix:** Move users to SSH keys, then set 'PasswordAuthentication no' and reload sshd.

### 25. WARN - X11 forwarding

X11Forwarding is yes.

**Fix:** Set 'X11Forwarding no' unless graphical forwarding is required.

### 26. WARN - Login rate limiting in place

fail2ban is not found.

**Fix:** Install fail2ban (or sshguard) so repeated failed logins are blocked.

### 27. WARN - Clock synchronised

Time synchronisation is not detected.

**Fix:** Enable systemd-timesyncd or chrony: log timestamps are evidence.

### 28. WARN - sudo does not skip the password

NOPASSWD rules: 1

Evidence: `/etc/sudoers: backup ALL=(ALL) NOPASSWD: /usr/bin/rsync`

**Fix:** Remove NOPASSWD where it is not strictly needed for automation.

### 29. WARN - Automatic security updates

No automatic update configuration found.

**Fix:** Install and enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family).

## Every check

### SSH

| Check | Status | Detail |
| --- | --- | --- |
| Direct root login over SSH | FAIL | PermitRootLogin is yes: root can sign in over SSH directly. |
| Password authentication over SSH | WARN | PasswordAuthentication is yes: every account can be attacked by password guessing. |
| Empty SSH passwords | PASS | PermitEmptyPasswords is no. |
| Authentication attempts per connection | WARN | MaxAuthTries is 6. |
| Login grace time | WARN | LoginGraceTime is 120 seconds. |
| X11 forwarding | WARN | X11Forwarding is yes. |
| TCP forwarding over SSH | WARN | AllowTcpForwarding is yes. |
| Idle SSH sessions time out | WARN | ClientAliveInterval is 0 seconds. |
| SSH port | INFO | sshd listens on port 22. |
| SSH access restricted to named users or groups | INFO | AllowUsers/AllowGroups: not set |

### Accounts

| Check | Status | Detail |
| --- | --- | --- |
| Only root has UID 0 | FAIL | Accounts with UID 0: backdoor |
| System accounts cannot log in | WARN | System accounts with a login shell: backdoor |
| No account with an empty password | FAIL | Accounts with an empty password: backdoor |
| Password expiry configured | WARN | Accounts whose password never expires: root |
| Password policy in login.defs | WARN | PASS_MAX_DAYS is 99999. |

### Sudo

| Check | Status | Detail |
| --- | --- | --- |
| sudo does not skip the password | WARN | NOPASSWD rules: 1 |
| sudo grants are scoped | INFO | Full ALL=(ALL) ALL grants: 2 |
| sudoers file permissions | PASS | Mode of /etc/sudoers is 0o440 |

### File permissions

| Check | Status | Detail |
| --- | --- | --- |
| Permissions on /etc/shadow | PASS | Mode is 0o640 (only root may read the password hashes). |
| Permissions on /etc/gshadow | PASS | Mode is 0o640 (only root may read the group password file). |
| Permissions on /etc/passwd | PASS | Mode is 0o644 (the account database must not be group- or world-writable). |
| Permissions on /etc/group | PASS | Mode is 0o644 (the group database must not be group- or world-writable). |
| Permissions on /etc/ssh/sshd_config | PASS | Mode is 0o644 (sshd configuration must not be writable by others). |
| Permissions on /etc/crontab | PASS | Mode is 0o644 (the system crontab must not be writable by others). |
| Permissions on /root | WARN | Mode of /root is 0o755. |
| No world-writable files in system directories | FAIL | World-writable files: /etc/cron.d/backdoor |
| No setuid files in temporary directories | FAIL | Setuid/setgid files in /tmp, /var/tmp or /dev/shm: /tmp/evil |

### Kernel

| Check | Status | Detail |
| --- | --- | --- |
| Address space layout randomisation | PASS | kernel.randomize_va_space = 2 (expected 2) |
| Kernel log readable by unprivileged users | WARN | kernel.dmesg_restrict = 0 (expected 1) |
| Kernel pointer addresses hidden | WARN | kernel.kptr_restrict = 0 (expected 1) |
| Reverse path filtering | PASS | net.ipv4.conf.all.rp_filter = 1 (expected 1) |
| ICMP redirects accepted | WARN | net.ipv4.conf.all.accept_redirects = 1 (expected 0) |
| ICMP redirects sent | PASS | net.ipv4.conf.all.send_redirects = 0 (expected 0) |
| Source-routed packets accepted | PASS | net.ipv4.conf.all.accept_source_route = 0 (expected 0) |
| SYN cookies | PASS | net.ipv4.tcp_syncookies = 1 (expected 1) |
| IP forwarding | PASS | net.ipv4.ip_forward = 0 (expected 0) |
| Hardlink protection | WARN | fs.protected_hardlinks = 0 (expected 1) |
| Symlink protection | WARN | fs.protected_symlinks = 0 (expected 1) |

### Network

| Check | Status | Detail |
| --- | --- | --- |
| Database and remote-access services not exposed | FAIL | Risky services listening on all interfaces: MySQL/MariaDB/3306 |
| Inventory of listening services | INFO | Listening on all interfaces: tcp/3306, tcp/22 |

### Firewall

| Check | Status | Detail |
| --- | --- | --- |
| Host firewall active | UNKNOWN | Could not determine the firewall state (no readable ufw, firewalld, nftables or iptables state). |

### Updates

| Check | Status | Detail |
| --- | --- | --- |
| No pending reboot for updates | PASS | No reboot pending. |
| Automatic security updates | WARN | No automatic update configuration found. |

### Logging

| Check | Status | Detail |
| --- | --- | --- |
| Journal persists across reboots | PASS | /var/log/journal exists, so the journal survives a reboot. |
| System audit daemon running | WARN | auditd is not installed. |
| Local syslog service configured | WARN | No rsyslog or syslog-ng configuration found. |
| Authentication log present | INFO | An authentication log is present. |

### Services

| Check | Status | Detail |
| --- | --- | --- |
| No legacy plaintext services installed | FAIL | Installed: telnetd (Telnet server (plaintext passwords)) |
| Login rate limiting in place | WARN | fail2ban is not found. |
| Mandatory access control enabled | UNKNOWN | SELinux and AppArmor state could not be read on this target. |
| Clock synchronised | WARN | Time synchronisation is not detected. |

### Scheduled tasks

| Check | Status | Detail |
| --- | --- | --- |
| Scheduled tasks are not writable by others | FAIL | Group- or world-writable cron entries: /etc/cron.d/backdoor |
| User crontabs | INFO | Non-root user crontabs: none |

## Not checked

These checks could not run on the target and are excluded from the score:

- **Host firewall active**: Could not determine the firewall state (no readable ufw, firewalld, nftables or iptables state).
- **Mandatory access control enabled**: SELinux and AppArmor state could not be read on this target.

## Method and limits

- Read-only: configuration files were read, nothing was written, installed or restarted.
- No commands were run against this target.
- The score weights each check by impact; checks that could not run are excluded rather than assumed to pass.
- A high score is not proof of a secure host. It means the reviewed settings matched this checklist.

