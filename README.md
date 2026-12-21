# HackNotes By Syntropy Security

Practical notes and walkthroughs from HackSmarter labs and engagement practice.

## HackSmarter Machines

### Staged

Medium Windows and Linux chain. An unrestricted PHP upload provides a web shell on an XAMPP host, the Winlogon auto-logon password is readable with `reg query`, and a chisel reverse tunnel exposes MariaDB for the final token. Windows Defender is enabled throughout.

- Writeup: [HackSmarter/Staged/WRITEUP.md](HackSmarter/Staged/WRITEUP.md)
- Automated solver: [HackSmarter/Staged/boot2root.py](HackSmarter/Staged/boot2root.py)

### Queued

Web-to-cloud chain. A Flask application leaks AWS credentials through local file inclusion, an SQS filename injection leads to SSH as `gregor`, and S3 plus KMS recover the root SSH key.

- Writeup: [HackSmarter/Queued/README.md](HackSmarter/Queued/README.md)

## Other Notes

- [DNS Footprinting](Footprinting/DNS/DNS.md)
- [Ligolo-ng Double Pivot and Multi-Hop](Pivoting%20%26%20Tunnelling/Ligolo-NG.md)
- [Multi-Hop Notes](Pivoting%20%26%20Tunnelling/Multi-Hop.md)
