# Incident Investigation Report: Hacked (CyberDefenders)

| Parameter | Value |
| :--- | :--- |
| **Case ID / Lab** | Hacked (SOC Analyst Tier 2 — Level 6) |
| **Platform** | CyberDefenders |
| **Category / Difficulty** | Endpoint Forensics (Linux DFIR) / Medium |
| **Evidence Analyzed** | Disk image `Webserver.E01` (LVM2: `VulnOSv2-vg-root`, `VulnOSv2-vg-swap_1`, `/dev/sda1`) |
| **Target Host & OS** | `VulnOSv2` (Ubuntu Linux, kernel `3.13.0-24-generic`, timezone `Europe/Brussels`) |
| **Tools Used** | FTK Imager, Autopsy, Hashcat (`-m 1800`, `rockyou.txt`), Linux CLI (`grep`, `strings`) |
| **Severity** | **Critical** — full host compromise (`root`), creation of backdoor accounts, and attempted anti-forensics |

---

## 1. Executive Summary

On October 5, 2019, the web server `VulnOSv2` suffered a full compromise originating from external host **`192.168.210.131`**. Initial access was achieved through a web application running an outdated **Drupal 7.26** CMS (`/var/www/html/jabc`) by executing a **PHP Meterpreter Reverse TCP** payload that connected back to the attacker's command-and-control (C2) server on port **`4444/TCP`**.

After establishing an initial foothold, the attacker escalated privileges to `root` using the Linux kernel local privilege escalation exploit **OverlayFS (`CVE-2015-1328`, `/tmp/37292.c`, authored by `rebel`)**. With superuser privileges, the adversary established persistence through two methods: creating a hidden system account **`php`** (`UID/GID 999`) with membership in the `sudo` group, and assigning the interactive shell `/bin/bash` to the built-in service account **`mail`** (`UID 8`). During subsequent interactive SSH sessions as `mail` (escalating via `sudo /bin/su -`), the attacker collected sensitive files (`flag.txt`, `.psql_history`), modified a web script (`scripts/update.php`), set a password for the `php` backdoor account, and attempted anti-forensics by opening `/var/log/lastlog` in `vim` and deleting the exploit source file `/tmp/37292.c`.

---

## 2. Investigation Workflow

1. **Image Structure Analysis & LVM2 Handling:** Upon loading `Webserver.E01` into Autopsy, partition `vol6 (Linux LVM 0x8e)` was not parsed natively by The Sleuth Kit. The root logical volume `VulnOSv2-vg-root` (`ext4`, 31,244 MB) was examined in FTK Imager and exported as a standalone `Raw` image for Autopsy indexing and Linux CLI string searching.
2. **Timestamp Normalization:** System timezone configuration in `/etc/timezone` identified `Europe/Brussels`. On the incident date (October 5, 2019), Central European Summer Time (**CEST, `UTC+2`**) was in effect, confirmed by an exact two-hour offset between `auth.log` entries (local time) and filesystem / `lastlog` timestamps (UTC).
3. **Authentication & Account Audit:** Reviewed `/var/log/auth.log`, `/var/log/lastlog`, `/etc/passwd`, `/etc/group`, `/etc/sudoers`, and `/etc/shadow`.
4. **Offline Password Recovery:** Extracted the `sha512crypt ($6$)` password hash from `/etc/shadow` and cracked it against the `rockyou.txt` wordlist using `Hashcat` (`-m 1800`).
5. **Activity Reconstruction & Web Forensics:** Analyzed `/root/.bash_history`, `/tmp` artifacts, `/etc/drupal/7` configuration, `bartik.info` theme metadata, and the PHP reverse shell payload.
6. **Deleted Exploit Recovery:** Inspected `/tmp` and deleted `ext4` directory entries to recover evidence related to `37292.c`.

---

## 3. Attack Timeline (UTC / CEST)

| Time (UTC) | Time (CEST, UTC+2) | Artifact Source | Event |
| :--- | :--- | :--- | :--- |
| `2019-10-05 10:34:36` | `12:34:36` | `bartik.info` (Accessed) | Access to Drupal 7.26 web application files |
| `2019-10-05 11:04:14` | `13:04:14` | `/tmp/apache-xTRhUVX` (Created/Modified) | Compilation/creation of ELF binary in `/tmp` during LPE stage |
| `2019-10-05 11:06:38` | `13:06:38` | `auth.log`, `/etc/passwd-`, `/etc/sudoers` | Execution of `useradd -d /usr/php -m --system --shell /bin/bash --skel /etc/skel -G sudo php` from `/tmp` (`pts/0`) |
| `2019-10-05 11:14:04` | `13:14:04` | `auth.log`, `/root/.profile` | Successful privilege escalation `su[2721]` to `root` |
| `2019-10-05 11:14:38` | `13:14:38` | `/etc/passwd` (Modified), `.bash_history` | Modification of `/etc/passwd` via `vim` (assigning `/bin/bash` to `mail`) |
| `2019-10-05 11:15:02` | `13:15:02` | `/root/flag.txt` (Accessed), `.bash_history` | Read `/root/flag.txt` |
| `2019-10-05 11:15:31` | `13:15:31` | `/root/.psql_history` (Accessed), `.bash_history` | Reviewed PostgreSQL command history (`cat .psql_history`), navigated to `/var/www/html/jabc`, edited `scripts/update.php` |
| `2019-10-05 11:18:23` | `13:18:23` | `auth.log` | Closed `su[2721]` session and terminated SSH connection `sshd[2624]` (`192.168.210.131`) |
| `2019-10-05 11:18:54` | `13:18:54` | `auth.log` | Subsequent SSH login as `mail` from `192.168.210.131:57704` (`sshd[2825]`), followed by `sudo /bin/su -` at `11:19:21` |
| `2019-10-05 11:19:34` | `13:19:34` | `/root/.viminfo` (Modified), `.bash_history` | Attempted to edit `/var/log/lastlog` using `vim` |
| `2019-10-05 11:20:57` | `13:20:57` | `auth.log` | Failed SSH login attempt as `mail` from `192.168.210.131:57706`, followed by successful login at `11:21:03` (`sshd[2999]`) |
| `2019-10-05 11:21:24` | `13:21:24` | `auth.log` | Failed `passwd php` attempt from an unprivileged session (`passwd[3080]`), followed by `sudo /bin/su -` at `11:21:30` |
| `2019-10-05 11:21:39` | `13:21:39` | `auth.log` | Successful password change for backdoor account `php` (`passwd[3097]`) |
| `2019-10-05 11:23:34` | `13:23:34` | `auth.log`, `lastlog` | Final SSH login as `mail` from `192.168.210.131:57708` (`sshd[3108]`), followed by `sudo /bin/su -` (`su[3164]`) at `11:23:39` |
| `2019-10-05 11:24:09` | `13:24:09` | `auth.log`, `/root/.bash_history` (Modified) | Deletion of `/tmp/37292.c` (`rm 37292.c`), termination of root session `su[3164]`, and bash history flush |
| `2019-10-05 11:24:11` | `13:24:11` | `auth.log` | Closed SSH session for user `mail` (`192.168.210.131`) |

---

## 4. Technical Walkthrough

### 4.1 System Identification & Timezone

Inspection of `/etc/timezone` confirmed the system timezone as **`Europe/Brussels`** (`CEST`, `UTC+2` in October), and log headers in `/var/log/auth.log` identified the compromised hostname as **`VulnOSv2`**.

![System Timezone](screenshots/01_etc_timezone.png)

---

### 4.2 Initial Access Vector & C2 (Drupal 7.26 + PHP Meterpreter)

Inspection of `/etc/drupal` confirmed an installation of **Drupal** branch `7`. The exact version was identified from packaging metadata in the default theme file `bartik.info`: **`Drupal 7.26`** (`datestamp = "1389815930"`, released `2014-01-15`). This version is severely outdated and vulnerable to remote SQL injection leading to remote code execution (**Drupalgeddon**, `CVE-2014-3704`).

![Drupal Config Directory](screenshots/14_etc_drupal_dir.png)

![Drupal Version in bartik.info](screenshots/15_drupal_bartik_info_version.png)

A PHP reverse shell script was discovered on the web server (under `/var/www/html/jabc`) — a classic **Metasploit PHP Meterpreter (`php/meterpreter/reverse_tcp`)** staged payload:
* **C2 Address & Port:** `$ip = "192.168.210.131";` and `$port = 4444;`
* **Execution Mechanism:** The script sequentially attempts to open a TCP socket via `stream_socket_client`, `fsockopen`, or `socket_create`/`socket_connect`, reads a 4-byte length header for the next stage (`unpack("Nlen", $len)`), loads the main payload into memory, and executes it via `eval($b)` (falling back to `create_function` to bypass Suhosin restrictions).

![PHP Meterpreter Reverse Shell](screenshots/16_php_meterpreter_reverse_shell.png)

---

### 4.3 Local Privilege Escalation (OverlayFS LPE)

The superuser command history (`/root/.bash_history`) recorded the deletion of an exploit source file in `/tmp`: `rm 37292.c`. The file `37292.c` (`ofs.c`) is the public Linux kernel **OverlayFS (`CVE-2015-1328`)** local privilege escalation exploit authored by **`rebel`**. Additional compilation and execution artifacts remained in `/tmp`, including `/tmp/apache-xTRhUVX` (an ELF binary created at `11:04:14 UTC`) and residual directory entries for `ofs-lib.so`.

---

### 4.4 Persistence & Account Compromise

Immediately after obtaining `root` privileges, the attacker created a hidden backdoor account and enabled persistent SSH access:

1. **Creation of Hidden `sudo` Account `php`:** At `13:06:38 CEST` (`11:06:38 UTC`), the following command was executed from `/tmp`:
   ```bash
   /usr/sbin/useradd -d /usr/php -m --system --shell /bin/bash --skel /etc/skel -G sudo php
   ```
   Using `--system` assigned the account a system-range `UID/GID = 999` (blending in with service accounts in `/etc/passwd` and `/etc/group`) while granting an interactive `/bin/bash` shell, home directory `/usr/php`, and `sudo` group membership (per `/etc/sudoers`: `%sudo ALL=(ALL:ALL) ALL`).

![Useradd php in auth.log](screenshots/08_auth_log_useradd_php.png)

![Group entry for php](screenshots/09_etc_group_php.png)

![Sudoers configuration](screenshots/10_etc_sudoers.png)

![Passwd entry for php](screenshots/11_etc_passwd_php_entry.png)

2. **Modification of Built-in Service Account `mail`:** At `11:14:38 UTC`, the attacker edited `/etc/passwd` to change the login shell of the `mail` service account (`UID 8`) to `/bin/bash`, converting it into an interactive account usable for SSH logins.

![Modified /etc/passwd](screenshots/06_etc_passwd_overview.png)

3. **Password Recovery from `/etc/shadow`:** Using **Hashcat** (`-m 1800`, `sha512crypt`) with the `rockyou.txt` wordlist, the weak password **`forensics`** was recovered in 1 second.

![Hashcat password recovery](screenshots/07_hashcat_cracked_forensics.png)

---

### 4.5 Post-Exploitation, SSH Activity & Anti-Forensics

Correlation of `/var/log/auth.log` and `/var/log/lastlog` confirmed that the last user to log in was **`mail`** (`UID 8`) from **`192.168.210.131`** (`2019-10-05 11:23:34 UTC` / `13:23:34 CEST`, `pts/1`, source port `57708`). In each SSH session, the attacker immediately escalated to root via `sudo /bin/su -`.

![auth.log in FTK Imager](screenshots/02_auth_log_ftk.png)

![Last SSH login for mail](screenshots/03_auth_log_last_login_mail.png)

![Full SSH and sudo sequence in auth.log](screenshots/04_auth_log_full_sequence.png)

![Binary lastlog records](screenshots/05_var_log_lastlog.png)

![Successful su to root](screenshots/12_auth_log_su_root.png)

Analysis of `/root/.bash_history` exposed the attacker's post-exploitation actions as `root`:
* **Host Reconnaissance & Secret Collection:** Executed `whoami`, `id`, `pwd`, `w`, read `/root/flag.txt`, and inspected PostgreSQL history (`/root/.psql_history`).
* **Web Directory Tampering:** Navigated to `/var/www/html/jabc`, checked `.htaccess`, and modified `scripts/update.php` with `vim`.
* **Backdoor Configuration:** Set the password for the `php` account (`passwd php` — succeeded on the second attempt after elevating to `root` at `13:21:39 CEST`).
* **Attempted Anti-Forensics:** Attempted to edit the binary login log (`vim /var/log/lastlog` at `11:19:34 UTC`, corroborated by `.viminfo`) and deleted the exploit source file (`cd /tmp/` -> `rm 37292.c` during the final session before logging out at `11:24:09 UTC`).

![Root bash_history](screenshots/13_root_bash_history.png)

---

## 5. Indicators of Compromise (IoCs)

| IoC Type | Value | Context |
| :--- | :--- | :--- |
| **Attacker / C2 IP Address** | `192.168.210.131` | Source of `mail` SSH sessions and PHP Meterpreter reverse TCP callback target |
| **C2 Network Port** | `4444/TCP` | Listener port configured in PHP Reverse Shell (`$port = 4444`) |
| **Malicious File (Deleted)** | `/tmp/37292.c` | OverlayFS LPE exploit source code (`CVE-2015-1328`, author `rebel`) |
| **Suspicious Binary** | `/tmp/apache-xTRhUVX` | ELF binary (12,193 bytes) created at `11:04:14 UTC` during LPE exploitation |
| **Modified Web Script** | `/var/www/html/jabc/scripts/update.php` | Web application file edited by the attacker as `root` |
| **Backdoor Account** | `php` (`UID 999`, `GID 999`, `/usr/php`, `/bin/bash`) | Hidden system account added to the `sudo` group |
| **Compromised Account** | `mail` (`UID 8`, `/var/mail`, `/bin/bash`) | Built-in service account granted an interactive shell and used for SSH access |
| **SHA-512 Hash / Password** | `$6$zLaoLV8N$...I5prE.` → `forensics` | Weak dictionary password cracked from `/etc/shadow` using `rockyou.txt` |

---

## 6. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Investigation Evidence |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1190` | Exploit Public-Facing Application | Outdated **Drupal 7.26** (`/etc/drupal/7`, `bartik.info`), vulnerable to `CVE-2014-3704` |
| **Execution** | `T1059.004` | Command and Scripting Interpreter: Unix Shell | Command execution via PHP Meterpreter and interactive `/bin/bash` sessions |
| **Persistence** | `T1136.001` | Create Account: Local Account | Creation of hidden system account `php` (`useradd --system -G sudo php`) |
| **Persistence** | `T1098` | Account Manipulation | Changing `mail` service account shell to `/bin/bash` in `/etc/passwd` and setting password for `php` |
| **Privilege Escalation** | `T1068` | Exploitation for Privilege Escalation | Linux kernel OverlayFS LPE exploit `/tmp/37292.c` (`CVE-2015-1328`) |
| **Privilege Escalation** | `T1548.003` | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Repeated execution of `sudo /bin/su -` from the compromised `mail` account |
| **Defense Evasion** | `T1070.002` | Indicator Removal: Clear Linux or Mac System Logs | Attempted manual editing of `/var/log/lastlog` via `vim` |
| **Defense Evasion** | `T1070.004` | Indicator Removal: File Deletion | Deletion of exploit source code via `rm 37292.c` in `/tmp` |
| **Discovery** | `T1033` | System Owner/User Discovery | Execution of `whoami`, `id`, and `w` recorded in `/root/.bash_history` |
| **Credential Access** | `T1552.003` | Unsecured Credentials: Bash History | Inspection of `/root/.psql_history` to harvest database credentials |
| **Command and Control** | `T1095` | Non-Application Layer Protocol | Direct TCP reverse connection from PHP Meterpreter to `192.168.210.131:4444` |

---

## 7. Remediation & Hardening Recommendations

1. **Host Isolation & Rebuild:** Because full `root` access was obtained and both system and web application files were modified (`scripts/update.php`, `/etc/passwd`), isolate the host from the network, preserve a forensic image, and rebuild the OS and web stack from a clean golden image.
2. **OS & CMS Patching:** Upgrade the Linux kernel to a supported version (mitigating `CVE-2015-1328` and related LPE vulnerabilities) and migrate off end-of-life **Drupal 7.26** to a currently supported CMS version with an enforced patch management cadence.
3. **Account Cleanup & Credential Rotation:** Remove the `php` backdoor account, restore `/usr/sbin/nologin` as the shell for `mail`, audit and revoke unauthorized entries in `/etc/sudoers` and `/etc/sudoers.d`, and rotate all local and PostgreSQL passwords to strong, unique credentials.
4. **SSH & Network Hardening:** Disable `PasswordAuthentication` and `PermitRootLogin` in `/etc/ssh/sshd_config` (enforce key-based authentication with an explicit `AllowUsers` allowlist), enforce strict outbound firewall rules (egress filtering would have blocked the `4444/TCP` callback), and mount `/tmp` with `noexec`.
5. **Monitoring & Detection (SOC/SIEM):** Forward system and application logs (`auth.log`, web server logs, `auditd`) centrally to an external SIEM to prevent local log tampering from concealing attacker activity. Deploy `auditd` rules and SIEM alerts for:
   * execution of `useradd` / `usermod` (especially combining `-G sudo` or `--system` with `/bin/bash`);
   * modifications to `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, and `/var/log/lastlog`;
   * invocation of compilers (`gcc`) or execution of binaries from `/tmp`, `/var/tmp`, or `/dev/shm` under web server accounts (`www-data`).