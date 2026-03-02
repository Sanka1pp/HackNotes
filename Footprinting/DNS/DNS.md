# FTP

Primitive protocol - created when no concept of network security existed -USES NO ENCRYPTION 

### Uses 2 channels

 - *port 21*: Control channel *(managers office - shows status codes)* 
 - *port 20*: Data Transfer Channel *(warehouse the manager monitors)*
---

### Has 2 Types of Connections 

  **Active** - client initiates connection on port 21 (& informs server which port to connect on)
	
  **Passive** (-pasv mode) - if client is behind firewall using this flag ensures server announces the port to connect to so both data and control channel connection request originate from the client 

    
#### Status codes for FTP are the same as HTTP status codes :

1xx	Informational
2xx	Success
3xx	Redirection/More Processing Required
4xx	Client Error
5xx	Server Error

---

### TFPT (Trivial FTP) - NO AUTHENTICATION MECHANISM 

TFTP is a simple file transfer protocol using UDP without user authentication, suitable only for local networks;

**Commands include `connect` (set host), `get` (download file), `put` (upload file), `quit` (exit), `status` (show current status), and `verbose` (toggle detailed info).**

---

### FOOTPRINTING FTP:

 - [ ] `find / -type f -name ftp* 2>/dev/null | grep scripts` :NMap command to Find all FTP scripts
 - [ ] `sudo nmap -sV -p21 -sC -A 10.11.12.13` :default script scan on FTP
---

 ### CONNECTING WITH FTP:
3 Ways to connect:

    ftp 10.11.12.13
    nc -nv 10.11.12.13 21
    telnet 10.11.12.13 21

**If the FTP server runs with TLS/SSL encryption then use:**

    openssl s_client -connect 10.11.12.13:21 -starttls ftp
---

### FTP ANONYMOUS LOGIN
 
    ftp <IP> 
    Username:anonymous
    Password:anonymous or plain enter key
    230 Success Connected to <IP>
    ftp>
---

### FTP Shell Commands

 - [ ] `ls -R` : recursive list all files (see everything at once)
 - [ ] `get <filename>` : Download a single file
 - [ ] `prompt off, recurse on, wget *` : Download everything recursively in the pwd without prompting
 - [ ] `wget -m --no-passive ftp://anonymous:anonymous@10.11.12.13` : Download All Available Files
 - [ ] `touch test.txt, put test.txt` : Check if we can write to the FTP server (if yes then web based RCE possible if FTP maps to Webroot on webserver)
---

## vsFTPd Overview

- **Default Config**: `/etc/vsftpd.conf`
- **Install Command**:
    ```bash
    sudo apt install vsftpd
    ```
---
### FTP Access Restrictions

- **Deny Users**: `/etc/ftpusers`
---
### Dangerous Settings for Anonymous Access

| Setting                             | Description                              |
|-------------------------------------|------------------------------------------|
| `anonymous_enable=YES`              | Allow anonymous login?                  |
| `anon_upload_enable=YES`            | Allow uploads by anonymous users?       |
| `anon_mkdir_write_enable=YES`       | Allow directory creation by anonymous?   |
| `no_anon_password=YES`              | Skip password for anonymous users?      |
| `anon_root=/home/username/ftp`      | Directory for anonymous access.         |
| `write_enable=YES`                  | Allow FTP commands for all users.       |

---

