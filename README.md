# HackNotes By Syntropy Security

Practical notes and walkthroughs from HackSmarter, HackTheBox, and engagement practice.

## HackSmarter Machines

### Staged

Medium Windows and Linux chain. An unrestricted PHP upload provides a web shell on an XAMPP host, the Winlogon auto-logon password is readable with `reg query`, and a chisel reverse tunnel exposes MariaDB for the final token. Windows Defender is enabled throughout.

- Writeup: [HackSmarter/Staged/WRITEUP.md](HackSmarter/Staged/WRITEUP.md)
- Automated solver: [HackSmarter/Staged/boot2root.py](HackSmarter/Staged/boot2root.py)

### Shadowgate-2

Target: `SG-DC01.shadowgate.local` (10.0.27.87) in the `shadowgate.local` domain. A Windows Server 2019 lab with MSSQL 2019, IIS 10, Active Directory, WinRM, ADCS ESC3 escalation via `Shadowgate-EnrollmentAgent`, and a chisel reverse SOCKS tunnel.

- Writeup: [HackSmarter/Shadowgate-2/WRITEUP.md](HackSmarter/Shadowgate-2/WRITEUP.md)
- Images: [HackSmarter/Shadowgate-2/images/](HackSmarter/Shadowgate-2/images)

### Triathlon

Target: `tri.lab` across three Windows Server 2022 hosts, BIKE-SRV (10.1.98.115), RUN-SRV (10.1.216.86), and SWIM-SRV (10.1.55.119). A no-credential Active Directory chain: public-roster OSINT yields usernames, a blind Kerberoast unlocks `j.reed`, a writable share on the CA host coerces `e.ackerlund`, an SMB relay into BIKE exposes a cached DCC2 hash for `m.pearson`, ESC7 CA-role abuse issues a domain-admin certificate, and DCSync recovers the krbtgt hash that is the scope answer.

- Writeup: [HackSmarter/Triathlon/WRITEUP.md](HackSmarter/Triathlon/WRITEUP.md)
- Images: [HackSmarter/Triathlon/images/](HackSmarter/Triathlon/images)

### Queued

Web-to-cloud chain. A Flask application leaks AWS credentials through local file inclusion, an SQS filename injection leads to SSH as `gregor`, and S3 plus KMS recover the root SSH key.

- Writeup: [HackSmarter/Queued/README.md](HackSmarter/Queued/README.md)

### Kiosk

Medium Windows kiosk escape and privilege-escalation chain. The lab's DarkHaven VDI desktop blocks drive redirection but still launches `cmd.exe` from its own Print dialog, Panther's unattend file gives up `svcuser`, an unquoted service path and a scheduled-task DLL search-order hijack hand over `dh_admin`, and a leet-variant local admin lands WinRM 5985 access.

- Writeup: [HackSmarter/Kiosk/WRITEUP.md](HackSmarter/Kiosk/WRITEUP.md)
- Evidence: [HackSmarter/Kiosk/images/](HackSmarter/Kiosk/images)

## HackTheBox Machines

### DoubleTake

Easy Linux target at `10.129.83.223` exposing only OpenSSH 10.6 and nginx 1.24.0 behind the Zentara HTTP Basic realm. A musl `crypt()` authentication bypass gives an Alpine container shell, a Firefox `logins.json` profile yields `bob`'s credentials and the user flag, and a Docker 29.5.0 `/deploy` archive overwrite replaces the container's `xz` helper to reach host root.

- Writeup: [HTB/DoubleTake/README.md](HTB/DoubleTake/README.md)
- Images: [HTB/DoubleTake/images/](HTB/DoubleTake/images)

### DarkTrust

Standalone Windows Server 2025 target at `10.129.85.168` (`DARKTRUST`, build 26100) exposing only IIS 10.0 on 443 and RDP on 3389. The HTTP.sys multi-range heap over-read (`CVE-2026-145705`, `iis2bleed`) leaks the ASP.NET `machineKey`, a forged `__VIEWSTATE` yields RCE as `svc_web`, a WinSCP saved session recovers `sarah`, and the CBS `ICbsSession9` external transformer executor (`CVE-2026-88235`) reads the protected root flag through a directory junction.

- Writeup: [HTB/DarkTrust/README.md](HTB/DarkTrust/README.md)
- Images: [HTB/DarkTrust/images/](HTB/DarkTrust/images)

### Enigma

Easy Linux target at `10.129.239.191` running Dovecot, nginx, and NFS. A wildcard NFS export leaks an onboarding PDF credential, password reuse opens webmail and a shared OpenSTAManager admin login, a P7M filename injection in the electronic-invoice importer yields a `www-data` web shell, a bcrypt hash cracks to the local `haris` password, and an OliveTin argument injection in a root-run action ends with a SUID root shell.

- Writeup: [HTB/Enigma/README.md](HTB/Enigma/README.md)
- Images: [HTB/Enigma/images/](HTB/Enigma/images)

### Connected

Easy Linux target at `10.129.245.100` (`connected.htb`) running a FreePBX 16 telephony stack on CentOS 7 with only SSH, HTTP, and HTTPS exposed. An unauthenticated stacked-query SQL injection in the Endpoint Manager ajax handler rewrites the administrator's SHA1 password hash, a firmware upload path traversal drops a PHP web shell as `asterisk`, and a pipe omitted from the `sysadmin_manager` hook denylist turns an incron trigger filename into root command execution that creates a uid-0 account.

- Writeup: [HTB/Connected/README.md](HTB/Connected/README.md)

## Other Notes

- [DNS Footprinting](Footprinting/DNS/DNS.md)
- [Ligolo-ng Double Pivot and Multi-Hop](Pivoting%20%26%20Tunnelling/Ligolo-NG.md)
- [Multi-Hop Notes](Pivoting%20%26%20Tunnelling/Multi-Hop.md)
