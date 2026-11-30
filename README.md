# HardServer

Automated, reversible hardening for Linux servers. HardServer configures OpenSSH, a
default-deny firewall, brute-force protection, audit rules, kernel network parameters and
automatic security updates, without the risk of locking you out of your own server.

![Bash](https://img.shields.io/badge/Bash-5.0%2B-4EAA25?logo=gnubash&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-Debian%20%7C%20RHEL%20%7C%20Arch%20%7C%20SUSE-FCC624?logo=linux&logoColor=black)
[![CI](https://github.com/simo-ansel/HardServer/actions/workflows/ci.yml/badge.svg)](https://github.com/simo-ansel/HardServer/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/License-MIT-blue)

---

## The problem it solves

A hardening script can easily lock you out: disable password authentication before an SSH
key is installed, and remote access is gone for good. HardServer is built around three
guarantees:

1. **It does not lock you out.** Before touching SSH it checks that the admin user can still
   log in: a working key in `authorized_keys` (or an SSH certificate authority), and no rule
   that would exclude that user (`PermitRootLogin no` for a root admin, an `AllowUsers` list
   without them, a port SELinux does not allow). If a check fails, nothing is changed.
2. **It validates before applying, and verifies after.** The SSH configuration is checked with
   `sshd -t` and reverted automatically if it is invalid or if the service fails to restart.
   After the restart, the values sshd actually uses (`sshd -T`) are compared with the requested
   ones, so a setting overridden by another file is reported instead of silently ignored.
3. **It is reversible.** Every file is backed up before it is changed, and `--rollback`
   restores the previous files, removes the ones HardServer created and reloads the affected
   services.

---

## Quick start

```bash
git clone https://github.com/simo-ansel/HardServer.git
cd HardServer

# 1. See how the server stands today (changes nothing)
sudo ./hardserver.sh --audit

# 2. Configure (optional: every setting has a safe default)
cp hardserver.conf.example hardserver.conf
nano hardserver.conf

# 3. See what would change
sudo ./hardserver.sh --dry-run

# 4. Apply
sudo ./hardserver.sh --apply
```

> **Before step 4 on a remote server**, make sure you can log in with an SSH key:
> ```bash
> ssh-keygen -t ed25519            # on YOUR computer, if you do not have a key yet
> ssh-copy-id user@server
> ssh user@server                  # must work without asking for a password
> ```
> After applying, **check access from a second terminal before closing the current session**.

The command-line output and the code comments are in Italian.

---

## Modes

| Command | What it does |
|---|---|
| `--audit` | Inspects the system and reports the state of every control. Changes nothing. |
| `--dry-run` | Lists every change that would be made. |
| `--apply` | Applies the hardening, backing up every file it touches. |
| `--rollback [session]` | Restores the latest backup session (or the one given) and reloads the affected services. |
| `--list-backups` | Lists the available backup sessions. |
| `--gen-ca [path]` | Generates an SSH certificate authority, on the admin machine. |
| `--help` | Shows the usage. |

---

## What it applies

### OpenSSH

Directives are written to `/etc/ssh/sshd_config.d/00-hardserver.conf`, leaving the main file
untouched. sshd keeps the **first** value it reads for each directive and reads drop-in files in
lexical order, so the `00-` prefix makes these settings win over distribution drop-ins such as
`50-cloud-init.conf` (which re-enables passwords on cloud images) or `50-redhat.conf`.

| Directive | Value | Why |
|---|---|---|
| `PermitRootLogin` | `no` | root is the first target of every automated attack |
| `PasswordAuthentication` | `no` | keys cannot be guessed, passwords can |
| `KbdInteractiveAuthentication` | `no` | another password-based way in |
| `PermitEmptyPasswords` | `no` | never acceptable |
| `MaxAuthTries` | `3` | fewer attempts per connection |
| `LoginGraceTime` | `30` | drops connections that never authenticate |
| `MaxStartups` | `10:30:60` | limits concurrent unauthenticated connections |
| `X11Forwarding`, `AllowAgentForwarding`, `AllowTcpForwarding` | `no` | the server cannot be used as a pivot |
| `PermitUserEnvironment` | `no` | users cannot inject environment variables into sshd |
| `ClientAliveInterval` × `ClientAliveCountMax` | `300` × `2` | idle sessions close after about 10 minutes |
| `LogLevel` | `VERBOSE` | Fail2Ban needs it to recognise failed attempts |
| `KexAlgorithms`, `Ciphers`, `MACs` | Curve25519, ChaCha20-Poly1305, AES-GCM, encrypt-then-MAC | no legacy algorithms |

Optional: a non-standard `Port`, an `AllowUsers` list and `TrustedUserCAKeys` for a certificate
authority.

### Firewall

Default policy: **deny incoming**, only the listed ports stay open. The SSH port in the new
configuration and the one in sshd's current configuration are always opened, before the
firewall is enabled, so neither the current session nor the next one is cut off. With firewalld,
ports are added to the active zone, and `--audit` lists the zone's open services and ports.

### Fail2Ban

Bans addresses that exceed the failed-login threshold. The configuration goes to `jail.local`,
not `jail.conf`, which package updates overwrite. Loopback and the networks in
`FAIL2BAN_IGNORE_IP` are never banned. On systems without `/var/log/auth.log` (Arch, recent
Fedora and Debian) it reads the systemd journal instead.

### Auditd

Rules go to `/etc/audit/rules.d/`, so they **survive a reboot** (rules added with `auditctl`
are lost). HardServer watches writes and attribute changes on sensitive files (`/etc/passwd`,
`/etc/shadow`, `/etc/sudoers`, `/etc/sudoers.d/`, …) and the system calls that load and unload
kernel modules (`init_module`, `finit_module`, `delete_module`), whichever tool performs them.

```bash
sudo ausearch -k hardserver_file
sudo ausearch -k hardserver_moduli
```

### Kernel parameters

Written to `/etc/sysctl.d/99-hardserver.conf` (for sysctl the **last** file wins, the opposite
of sshd):

- reverse-path filtering against spoofed source addresses (`rp_filter`)
- ICMP redirects refused and not sent, source routing disabled
- SYN-flood protection (`tcp_syncookies`)
- martian packets logged, broadcast pings ignored
- kernel addresses and the kernel log hidden from unprivileged users (`kptr_restrict`, `dmesg_restrict`)
- symlink and hardlink protection in world-writable directories (`protected_symlinks`, `protected_hardlinks`)

### Automatic security updates

`unattended-upgrades` on Debian/Ubuntu; `dnf-automatic` on Fedora/RHEL, configured to
**install** security updates (its default only downloads them) and enabled through its timer
(`dnf5-automatic.timer` on Fedora 41 and later).

---

## SSH certificate authority

With `authorized_keys`, every server must be updated by hand whenever someone joins or leaves.
With a CA, servers trust **one key**: signed certificates work everywhere and expire on their own.

**1. Generate the CA** on your own machine, not on the server:

```bash
./hardserver.sh --gen-ca ~/.ssh/hardserver_ca
```

The private key never goes to a server: whoever holds it can sign certificates for any user.

**2. Sign a user's key:**

```bash
ssh-keygen -s ~/.ssh/hardserver_ca -I "cert-admin" -n admin -V +52w ~/.ssh/id_ed25519.pub
```

`-n` is the server user the certificate is valid for, `-V` its validity.

**3. Install the CA on the server**, in `hardserver.conf`:

```bash
SSH_USE_CA=true
SSH_CA_PUBKEY="/root/hardserver_ca.pub"
```

then `sudo ./hardserver.sh --apply`. The public key is installed in `/etc/ssh/ca/` and referenced
by `TrustedUserCAKeys`. HardServer refuses a file that contains a private key.

**4. Connect:** `ssh -i ~/.ssh/id_ed25519 admin@server` (the certificate is picked up
automatically when it sits next to the key as `id_ed25519-cert.pub`).

---

## Supported distributions

| Family | Distributions | Firewall | SSH unit |
|---|---|---|---|
| Debian | Ubuntu, Debian, Mint, Pop!_OS, Kali | UFW, installed if missing | `ssh` |
| RHEL | Fedora, CentOS, Rocky, AlmaLinux, Oracle | firewalld, installed if missing | `sshd` |
| Arch | Arch, Manjaro, EndeavourOS | UFW, if installed | `sshd` |
| SUSE | openSUSE, SLES | firewalld, if installed | `sshd` |

Package manager, SSH unit, log paths, firewall and MAC system (SELinux or AppArmor) are detected
at start-up. A system with neither UFW nor firewalld (for example plain nftables rules) keeps its
firewall as it is, and the run says so.

---

## Rollback: what it covers

`--rollback` restores **files**: the previous versions come back, the files HardServer created
are removed, then sshd (only if its restored configuration passes `sshd -t`), Fail2Ban, auditd
and sysctl reload them.

Two things are not undone: **firewall rules** and **installed packages**, which are managed with
their own tools (`ufw`, `firewall-cmd`, the package manager). Kernel parameters removed from the
files keep their current value until the next reboot.

Each `--apply` creates a new session, and `--rollback` restores the latest one. To go back to the
state before the first run, restore the oldest session: `--list-backups`, then
`--rollback <session>`.

---

## Troubleshooting

**I cannot log in over SSH any more.** From the machine's console (physical, or the VM/provider console):

```bash
sudo /path/to/hardserver.sh --rollback
```

**I only want to undo the SSH settings.**

```bash
sudo rm /etc/ssh/sshd_config.d/00-hardserver.conf
sudo systemctl restart sshd        # ssh on Debian/Ubuntu
```

**The script says I would be locked out.** That is the intended behaviour: the admin user has no
SSH key, or a rule would exclude them. Install a key with `ssh-copy-id user@server` and run again.

**Fail2Ban banned me.** `sudo fail2ban-client set sshd unbanip YOUR_IP`, and add your network to
`FAIL2BAN_IGNORE_IP`.

**SELinux and a custom SSH port.** Allow the port first:
`sudo semanage port -a -t ssh_port_t -p tcp 2222`.

---

## Project structure and tests

```
HardServer/
├── hardserver.sh              Entry point: parses the mode
├── hardserver.conf.example    Configuration template
├── lib/
│   ├── ui.sh                  Terminal output and result log
│   ├── distro.sh              Distribution and tool detection
│   ├── preflight.sh           Anti-lockout checks, run before anything else
│   ├── backup.sh              Backups, rollback, service reload
│   ├── ssh.sh                 OpenSSH configuration, validation, verification
│   ├── ssh_ca.sh              Certificate authority
│   └── services.sh            Firewall, Fail2Ban, auditd, kernel, updates
└── tests/
    ├── smoke.sh               End-to-end test, run inside a throwaway container
    └── run-in-container.sh    Runs it with podman or docker
```

Each module has one responsibility and exposes prefixed functions (`ui::`, `ssh::`, …). Every
function that changes the system has a matching `::audit` function that checks the same state
without touching it, so `--audit` and `--apply` cannot drift apart.

**Tests.** `tests/smoke.sh` runs inside a container that contains a cloud-init drop-in and a
leftover from an older version, then checks the result: the effective sshd settings after
`--apply`, the state after `--rollback`, `--dry-run` changing nothing, and the anti-lockout
refusals. CI runs it on Debian 12, Ubuntu 24.04 and Fedora, plus `shellcheck -S warning`, on
every push.

```bash
tests/run-in-container.sh debian:12
```

Containers have no systemd or netfilter, so the test covers the logic (SSH configuration,
preflight checks, backup and rollback), not the running services.

---

## License

MIT, see [LICENSE](LICENSE).
