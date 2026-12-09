# DFIR Investigation Report — CyberDefenders: l337 S4uc3

| Field | Details |
| :--- | :--- |
| **Platform / Challenge** | CyberDefenders — [l337 S4uc3](https://cyberdefenders.org/blueteam-ctf-challenges/l337-s4uc3/) (SOC Analyst Tier 2 / Level 6) |
| **Category** | Endpoint Forensics & Network Forensics |
| **Difficulty** | Medium |
| **Evidence Analyzed** | Network capture `GrrCON.pcapng`, Linux memory snapshot `webserver.vmss` (Ubuntu 10.04, kernel `2.6.32-38-server x86_64`), `System.map-2.6.32-38-server` |
| **Tools Used** | Wireshark, Volatility 3 (`v2.28.2`), custom Python automation (`vol3-isf-auto` with `dwarf2json`, `gcc`, and VMware `.vmss` parser) |
| **MITRE ATT&CK Tactics** | Reconnaissance, Initial Access, Execution, Persistence, Defense Evasion, Credential Access, Discovery, Collection, Command and Control, Exfiltration |

---

## 1. Executive Summary

This report documents the digital forensics and incident response (DFIR) investigation of the **l337 S4uc3** lab (originally based on the GrrCON 2013 forensic challenge). Analysis of combined network telemetry (`GrrCON.pcapng`) and volatile memory (`webserver.vmss`) revealed a multi-stage targeted intrusion affecting two internal hosts on the `172.16.0.0/24` subnet: a Windows 7 workstation (`172.16.0.109`) and an Ubuntu 10.04 web server (`WWW01`, internal IP `172.16.0.108`, external IP `74.204.41.73`).

The intrusion unfolded across two correlated attack chains:
1. **Web Server Compromise (`WWW01` / `172.16.0.108`):** Following initial network reconnaissance (ARP, ICMP, TCP `3389`, and UDP `31708` probing), the attacker authenticated into an internet-exposed phpMyAdmin instance (`/pma/index.php`) using the `root` account (`66Hx8jjG`). The attacker then deployed a **PHP Meterpreter** payload over **TCP port 4444** running under `www-data` (UID `33`), spawned an interactive `/bin/sh` shell (`apache2 → sh → sh`), archived target data into `unimportant.tar.gz`, and exfiltrated the archive over HTTP via `Wget`.
2. **Workstation Infection (`172.16.0.109`) & Credential Theft via Zeus:** The Windows 7 endpoint downloaded a double-extension dropper (`NewDesign.jpg.exe`) from C2 server `88.198.6.20`, followed by the main trojan binary (`bt.exe`) and encrypted configuration (`cf.bin`). **Zeus** exfiltrated stolen data over HTTP `POST /gt.php`, capturing WordPress credentials for user `Jsmith` (`wM812ugu`) on `development.wse.local` along with the password (`1qBeJ2Az`) for a protected blog post. The external attacker subsequently leveraged the stolen credentials and post password to access the restricted WordPress entry (`/wp/blog/?p=3`).

Analyzing the Linux memory dump in **Volatility 3** required resolving two technical blockers: extracting raw physical RAM from a standalone VMware `.vmss` snapshot (`0xbed2bed2`, `Memory` block at offset `0x20000`) and dynamically compiling a custom Intermediate Symbol File (ISF) for the legacy `2.6.32-38-server` kernel. Once converted to `webserver.raw`, memory analysis confirmed the active webshell process tree (`apache2 (1042) → sh (1274) → sh (1275)`), its underlying mapped executable (`/bin/dash`), and residual artifacts of the archiving process (`tar`, PID `1386`).

---

## 2. Environment & Assets Involved

| IP Address | MAC Address | Host / OS / Services | Role in Incident |
| :--- | :--- | :--- | :--- |
| `172.16.0.1` | `00:90:7f:80:9e:b9` (WatchGuard) | Perimeter firewall / NAT gateway | Ingress point for external attacker traffic into the internal LAN |
| `172.16.0.108` (`74.204.41.73` ext) | `00:50:56:96:39:7c` (VMware) | `WWW01` — Ubuntu 10.04 (`Linux 2.6.32-38-server x86_64`), `Apache/2.2.14`, `PHP/5.3.2-1ubuntu4.20`, MySQL, phpMyAdmin (`/pma/`), WordPress (`development.wse.local`) | Compromised web server (phpMyAdmin → PHP Meterpreter → webshell → data exfiltration) |
| `172.16.0.109` | `00:50:56:96:79:d6` (VMware) | Windows 7 (`Windows NT 6.1`, IE 7/8), user `Jsmith` | Workstation infected with Zeus banking/credential-stealing trojan |
| `88.198.6.20` | — | External server (`Apache/2.4.4 (Win32) OpenSSL/1.0.1e PHP/5.5.0`) | Zeus C2 server & payload host (`/NewDesign.jpg.exe`, `/bt.exe`, `/cf.bin`, `/gt.php`) |
| `74.125.225.112` | — | External IP (Google range) | Destination IP observed in IDS alert IP header telemetry for `172.16.0.109` |

---

## 3. Incident Timeline

> Capture start reference (`Frame 1`, `t = 0.000s`): **2013-09-10 22:51:07.894 UTC**.

| Relative Time | Approx. UTC | Frame / Stream | Source → Destination | Event Description |
| :--- | :--- | :---: | :--- | :--- |
| `0.000s` | `22:51:07.894` | `1`–`13` | `172.16.0.1 → 172.16.0.108` | ARP resolution for `172.16.0.108` followed by ICMP Echo probes (`TTL=43`) |
| `13.029s` | `22:51:20` | `20`–`21` | `172.16.0.1 → 172.16.0.108` | TCP SYN probe targeting port `3389` (RDP) |
| `21.71s–33.52s` | `22:51:29–22:51:41` | `348`–`598` | `172.16.0.1 → 172.16.0.108` | Repeated UDP probes (`39709 → 31708`, `Len=300`) eliciting `ICMP Port unreachable` |
| `103.835s` | `22:52:51` | `3472` | `172.16.0.109 → 88.198.6.20` | Initial Zeus dropper download: `GET /NewDesign.jpg.exe` |
| `118.887s` | `22:53:06` | `3510` | `172.16.0.109 → 88.198.6.20` | Second-stage binary download: `GET /bt.exe` |
| `151.215s` | `22:53:39` | `3609` | `172.16.0.109 → 88.198.6.20` | Encrypted Zeus configuration download: `GET /cf.bin` |
| `~181s` | `22:54:09` | Stream `147` | `172.16.0.109 → 88.198.6.20` | Zeus C2 check-in / exfiltration: `POST /gt.php` (`268 B` request, `64 B` encrypted reply) |
| `240.386s` | `22:55:08` | `3897`–`3922` | `172.16.0.1 → 172.16.0.108` | Successful phpMyAdmin login (`POST /pma/index.php`) as `root` / `66Hx8jjG` |
| `240.455s` | `22:55:08` | `3913` | `172.16.0.109 → 88.198.6.20` | Large Zeus data upload to C2 (`POST /gt.php`, `4473 B`) |
| `241.35s–257.68s` | `22:55:09–22:55:25` | `4003`–`4077` | `172.16.0.1 ↔ 172.16.0.108:4444` | Active PHP Meterpreter session (`stdapi_sys_config_getuid`, `stdapi_sys_config_sysinfo`) |
| `321.960s` | `22:56:29` | `4282` | `172.16.0.109 → 172.16.0.108` | Legitimate user `Jsmith` logs into WordPress (`pwd=wM812ugu`) over plaintext HTTP |
| `327.533s` | `22:56:35` | `4410` | `172.16.0.109 → 172.16.0.108` | Victim visits `/wp/blog/` carrying cookie `wp-postpass_...=1qBeJ2Az` |
| `451.666s` | `22:58:39` | `5304` | `172.16.0.1 → 172.16.0.108` | Exfiltration of `GET /unimportant.tar.gz` via `Wget` |
| `~700s–776s` | `23:03–23:04` | `5377`–`5617` | `172.16.0.1 → 74.204.41.73` | Attacker accesses WordPress (`wp-login.php`, `wp-admin`, `post.php?action=edit&post=3`) |
| `776.111s` | `23:04:04.005` | `5743`–`5747` | `172.16.0.1 → 172.16.0.108` | Attacker submits stolen post password `1qBeJ2Az` to `POST /wp-pass.php` and reads `/wp/blog/?p=3` |

---

## 4. Technical Walkthrough

### 4.1. Lab Overview

The CyberDefenders **l337 S4uc3** challenge requires correlating network packet captures with Linux memory forensics to identify Zeus malware activity, uncover how the web server was breached, and reconstruct attacker actions.

![CyberDefenders l337 S4uc3 challenge overview](screenshots/01_lab_overview.png)

---

### 4.2. Network Reconnaissance

Immediately at the start of the capture (`Sep 10, 2013 22:51:07.894 UTC`), the WatchGuard perimeter gateway (`172.16.0.1`, `00:90:7f:80:9e:b9`) forwards reconnaissance traffic toward `172.16.0.108` (`00:50:56:96:39:7c`): ARP resolution, ICMP Echo requests with `TTL=43` (indicating external routed traffic), and TCP SYN probes targeting port `3389` (RDP).

![Initial ARP, ICMP, and TCP SYN port 3389 reconnaissance](screenshots/03_initial_arp_icmp_tcp_scan.png)

Between `21.71s` and `33.52s`, additional UDP probing targets port `31708` from source port `39709` with 300-byte payloads, triggering `ICMP Destination unreachable (Port unreachable)` responses from the server:

```text
udp.port == 31708
```

![UDP scanning targeting port 31708 on 172.16.0.108](screenshots/13_udp_port_scan_31708.png)

---

### 4.3. Zeus Malware Infection on Workstation `172.16.0.109`

Filtering for executable transfers (`tcp contains "exe"`) reveals the Windows 7 host `172.16.0.109` downloading two PE binaries from `88.198.6.20`:
* **Frame 3472 (`103.835s`):** `GET /NewDesign.jpg.exe HTTP/1.1` — initial dropper masquerading as an image via a double file extension.
* **Frame 3510 (`118.887s`):** `GET /bt.exe HTTP/1.1` — second-stage Zeus trojan binary.

![Download of NewDesign.jpg.exe and bt.exe from 88.198.6.20](screenshots/18_zeus_droppers_exe.png)

At `151.215s` (**Frame 3609**), the infected host retrieves `cf.bin` from `88.198.6.20` — the encrypted binary configuration file characteristic of **Zeus**:

![Zeus encrypted configuration download cf.bin](screenshots/09_zeus_config_cf_bin.png)

Following `tcp.stream eq 147` (`22:54:09 GMT`) shows encrypted C2 communication: an HTTP `POST /gt.php` request (`268 bytes`, IE 7 User-Agent on `Windows NT 6.1`) sent to `88.198.6.20` (`Apache/2.4.4 (Win32) OpenSSL/1.0.1e PHP/5.5.0`), returning a 64-byte encrypted payload.

![TCP stream 147 showing Zeus C2 POST to /gt.php](screenshots/04_zeus_c2_post_gt_php.png)

IDS alert telemetry and threat intelligence references confirm the malware family as **Zeus** (`www.secureworks.com/research/threats/zeus/?threat=zeus`) associated with internal host `172.16.0.109`.

![Threat intelligence reference identifying Zeus malware](screenshots/06_ids_zeus_reference.png)

![IDS IP header information for infected host 172.16.0.109](screenshots/07_ids_ip_header_172_16_0_109.png)

---

### 4.4. Web Server Compromise (`WWW01`) & PHP Meterpreter

In `tcp.stream eq 148` (`22:55:03 GMT`), reconnaissance hits `/pma/js/messages.php` on external IP `74.204.41.73`. Server response headers expose `Apache/2.2.14 (Ubuntu)`, `PHP/5.3.2-1ubuntu4.20`, and an accessible **phpMyAdmin** console (`Set-Cookie: phpMyAdmin=...`).

![Server fingerprinting via /pma/js/messages.php on 74.204.41.73](screenshots/05_pma_server_fingerprint.png)

In **Frame 3897** (`240.386s`), the attacker submits valid administrative credentials to `POST /pma/index.php`:
* `pma_username`: **`root`**
* `pma_password`: **`66Hx8jjG`**
* `token`: `b7aad621db97d56771d6316a6d0b71e9`

![phpMyAdmin root credentials captured in HTTP POST](screenshots/16_pma_root_credentials.png)

The server responds with `HTTP/1.1 302 Found` (**Frame 3906**) and grants an authenticated session (`GET /pma/index.php?token=d10fd08e2bcb75b75938661dce300518`, **Frame 3922**). Simultaneously (**Frame 3913**, `240.455s`), `172.16.0.109` sends a 4,473-byte encrypted exfiltration POST to `88.198.6.20/gt.php`.

![phpMyAdmin login redirect alongside Zeus POST /gt.php exfiltration](screenshots/08_pma_login_and_zeus_exfil.png)

Immediately after phpMyAdmin access, the attacker establishes a **PHP Meterpreter** session on default Metasploit port **TCP 4444** (`172.16.0.1:43614 ↔ 172.16.0.108:4444`). Filtering with `tcp contains "sysinfo"` highlights the session frames (misdissected by Wireshark as `SMPP Bind_receiver` due to Meterpreter's binary TLV framing).

![Meterpreter command and control traffic on TCP port 4444](screenshots/14_meterpreter_port_4444_packets.png)

Inspecting the TCP stream (**Packet 4039**) reveals attacker discovery commands (`stdapi_sys_config_getuid` and `stdapi_sys_config_sysinfo`) and the victim server's responses:
* User context: **`www-data (33)`**
* Hostname & kernel banner: **`Linux WWW01 2.6.32-38-server #83-Ubuntu SMP Wed Jan 4 11:26:59 UTC 2012 x86_64`**

![Meterpreter getuid and sysinfo output showing www-data and WWW01](screenshots/15_meterpreter_getuid_sysinfo.png)

Captured PHP Meterpreter stager code (`stdapi_fs_file_expand_path`) demonstrates cross-platform shell invocation: when running on non-Windows targets, requests for `%COMSPEC%` resolve directly to `/bin/sh`.

![PHP Meterpreter stdapi_fs_file_expand_path resolving %COMSPEC% to /bin/sh](screenshots/19_php_meterpreter_expand_path.png)

---

### 4.5. WordPress Credential Theft & Unauthorized Post Access

At `321.960s` (**Frame 4282**), the victim on the Zeus-infected machine `172.16.0.109` authenticates to the internal WordPress portal (`development.wse.local` / `172.16.0.108`) over unencrypted HTTP:
* `log`: **`Jsmith`**
* `pwd`: **`wM812ugu`**
* `redirect_to`: `wp-admin/`

![Plaintext WordPress login for user Jsmith from 172.16.0.109](screenshots/10_wp_victim_login_jsmith.png)

At `327.533s` (**Frame 4410**), `172.16.0.109` requests `GET /wp/blog/`, sending the password cookie for a protected WordPress post (`wp-postpass_a5577c39a5e03f6773efea4725288325=1qBeJ2Az`) alongside `wordpressuser=Jsmith` and MD5 hash `d1a75ce7d9745ad470720f0bd68ea02d`.

![HTTP request showing wp-postpass cookie value 1qBeJ2Az](screenshots/11_wp_postpass_cookie.png)

Wireshark's HTTP Export Objects list (`Frames 5377–5617`) tracks the external attacker subsequently navigating WordPress via `74.204.41.73` (`wp-admin`, `wp-login.php`, `post.php?action=edit&post=3`, and `wp-pass.php`).

![HTTP objects listing Zeus /gt.php and attacker WordPress requests](screenshots/02_http_objects_wp_and_zeus.png)

Filtering for the stolen post password (`frame contains "1qBeJ2Az"`) confirms unauthorized reuse: at **Sep 10, 2013 23:04:04.005 UTC** (**Frame 5743**), traffic from `172.16.0.1` posts `1qBeJ2Az` to `/wp-pass.php`, receives `302 Found`, and retrieves the protected post via `GET /wp/blog/?p=3`.

![Attacker submitting stolen password 1qBeJ2Az to /wp-pass.php](screenshots/12_attacker_wp_pass_access.png)

---

### 4.6. Data Staging & Exfiltration

Using the shell on `WWW01`, the attacker packaged collected files into `unimportant.tar.gz` within the web root. Filtering with `tcp contains "Wget"` locates **Frame 5304** (`451.666s`), where the attacker downloads the staged archive:
* `GET /unimportant.tar.gz HTTP/1.1` (`172.16.0.1 → 172.16.0.108`)

![Exfiltration of unimportant.tar.gz using Wget](screenshots/17_wget_exfil_unimportant_tar_gz.png)

---

### 4.7. Linux Memory Forensics (`webserver.vmss`) in Volatility 3

#### Engineering Workaround for Legacy Kernel & Standalone `.vmss`

Analyzing `webserver.vmss` natively in **Volatility 3 (v2.28.2)** presented two hurdles:
1. **Missing Symbol Table (ISF):** Ubuntu 10.04 (`2.6.32-38-server`, 2012) is absent from public Volatility 3 symbol indices (`Abyss-W4tcher/volatility3-symbols`) and official `-dbgsym` mirrors.
2. **VMware `.vmss` Layer Compatibility:** Volatility 3 activates `VmwareLayer` only for `.vmem + .vmss` pairs. A standalone `.vmss` (`magic: 0xbed2bed2`) fell back to `FileLayer`, causing the `0x20000`-byte VMware header to be misidentified as a physical KASLR shift (`physical 20000`), breaking virtual-to-physical page translation and returning empty `linux.pslist` / `linux.psaux` outputs.

To resolve this reproducibly, a custom Python pipeline (`vol3-isf-auto`) was built to:
* parse the VMware `.vmss` binary structure (`memory` group, `Memory` tag, and `regionPPN`/`regionPageNum`/`regionSize` metadata) to extract a clean physical memory image (`webserver.raw`);
* download legacy `linux-headers-2.6.32-38-server` and `linux-headers-2.6.32-38` `.deb` packages from `old-releases.ubuntu.com`, patch `compiler-gcc<major>.h`, include `net/if_inet6.h` (`struct inet6_dev`), and compile a DWARF-4 object file;
* generate and patch the Volatility 3 ISF (`ubuntu_2.6.32-38-server_2.6.32-38.83_amd64.json.xz`) via `dwarf2json` + `System.map-2.6.32-38-server` and install it directly into Volatility 3's `symbols/linux` directory.

#### Key Memory Findings (`webserver.raw`)

Running `vol -f webserver.raw linux.pslist` and `vol -f webserver.raw linux.psaux` confirmed the active webshell execution chain spawned by an Apache worker process under `www-data` (UID `33`):

```text
OFFSET (V)       PID   PPID  UID  COMM     ARGS
0x8800176e2e00   1032  1     0    apache2  /usr/sbin/apache2 -k start
0x88000a3a1700   1042  1032  33   apache2  /usr/sbin/apache2 -k start
0x880006dd8000   1274  1042  33   sh       sh -c /bin/sh
0x88000a9b1700   1275  1274  33   sh       /bin/sh
```

![Volatility 3 linux.psaux output confirming apache2 (1042) spawning sh (1274)](screenshots/20_vol3_psaux_webshell.png)

Additional memory artifacts corroborate the network timeline:
* **Mapped Binary (`PID 1274`):** Inspecting process memory mappings confirms the first mapped executable path is `/bin/dash` (the default `/bin/sh` symlink target on Ubuntu).
* **Kernel Structure Inspection (`PID 1274`):** Inspecting `task_struct` at `0xffff880006dd8000` shows `latency_record_count = 0`.
* **Terminated Processes (`linux.psscan`):** Physical memory scanning surfaced `EXIT_ZOMBIE` process structures for **`tar` (`PID 1386`, offset `0x6e2dc00`)** — matching the staging of `unimportant.tar.gz` — alongside terminated `bash` (`PIDs 1365–1423`), `sshd` (`PIDs 1281, 1349`), and `sed` (`PID 1381`) processes.

---

## 5. Indicators of Compromise (IoCs)

### Network Indicators
| Type | Indicator | Description / Context |
| :--- | :--- | :--- |
| IPv4 (C2) | `88.198.6.20` | Zeus C2 server and malware staging host (`Apache/2.4.4 Win32`) |
| URL | `http://88.198.6.20/NewDesign.jpg.exe` | Initial Zeus dropper with double file extension |
| URL | `http://88.198.6.20/bt.exe` | Second-stage Zeus executable payload |
| URL | `http://88.198.6.20/cf.bin` | Encrypted Zeus configuration binary |
| URL | `http://88.198.6.20/gt.php` | Zeus C2 exfiltration gate (`HTTP POST`) |
| URL | `http://74.204.41.73/unimportant.tar.gz` | Staged archive exfiltrated via `Wget` |
| C2 Channel | `172.16.0.108:4444` (TCP) | PHP Meterpreter reverse/bind shell session |
| Network Probe | `UDP 31708` (`src 39709`, `Len=300`) | Reconnaissance probing against `172.16.0.108` |

### Host, File & Credential Indicators
| Type | Indicator | Context |
| :--- | :--- | :--- |
| File (Windows) | `NewDesign.jpg.exe`, `bt.exe`, `cf.bin` | Zeus dropper, binary, and config on `172.16.0.109` |
| File (Linux) | `unimportant.tar.gz` | Archive staged in web root on `WWW01` for exfiltration |
| Process Tree (RAM) | `apache2 (1042) → sh (1274: sh -c /bin/sh) → sh (1275: /bin/sh)` | Active webshell spawned under `www-data` (UID `33`), mapped to `/bin/dash` |
| Process (RAM) | `tar (PID 1386, EXIT_ZOMBIE)` | Archiving utility used prior to exfiltration |
| Credentials (phpMyAdmin) | `root` : `66Hx8jjG` | Compromised database admin account (`/pma/index.php`) |
| Credentials (WordPress) | `Jsmith` : `wM812ugu` (MD5: `d1a75ce7d9745ad470720f0bd68ea02d`) | Harvested by Zeus from `172.16.0.109` (`development.wse.local`) |
| Post Password | `1qBeJ2Az` (`wp-postpass_...`) | Stolen cookie value reused by attacker to unlock `/wp/blog/?p=3` |

---

## 6. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence |
| :--- | :--- | :--- | :--- |
| **Reconnaissance** | `T1595.001` | Active Scanning: Scanning IP Blocks | ICMP Echo, TCP SYN `3389`, and UDP `31708` probes against `172.16.0.108` (`Frames 8–21, 348–598`) |
| **Initial Access** | `T1190` / `T1078` | Exploit Public-Facing Application / Valid Accounts | Unauthorized login to exposed phpMyAdmin (`/pma/index.php`) using `root` / `66Hx8jjG` (`Frame 3897`) |
| **Initial Access** | `T1204.002` | User Execution: Malicious File | Download of masqueraded dropper `NewDesign.jpg.exe` on `172.16.0.109` (`Frame 3472`) |
| **Execution** | `T1059.004` | Command and Scripting Interpreter: Unix Shell | `apache2 (1042)` spawning `sh -c /bin/sh (1274)` and `/bin/sh (1275)` (`/bin/dash`) |
| **Persistence** | `T1505.003` | Server Software Component: Web Shell | PHP Meterpreter execution within Apache (`www-data`) context |
| **Defense Evasion** | `T1036.007` | Masquerading: Double File Extension | Dropper named `NewDesign.jpg.exe` |
| **Credential Access** | `T1056` / `T1185` | Input Capture / Browser Session Hijacking | Zeus capturing WordPress credentials (`Jsmith`/`wM812ugu`) and `wp-postpass` cookie (`1qBeJ2Az`) |
| **Discovery** | `T1082` / `T1033` | System Information & System Owner/User Discovery | Meterpreter `stdapi_sys_config_sysinfo` (`WWW01`, `2.6.32-38-server`) and `stdapi_sys_config_getuid` (`www-data`) |
| **Collection** | `T1560.001` | Archive Collected Data: Archive via Utility | `tar` (`PID 1386`) packaging files into `unimportant.tar.gz` |
| **Command and Control** | `T1071.001` | Application Layer Protocol: Web Protocols | Zeus HTTP C2 traffic (`GET /cf.bin`, `POST /gt.php`) to `88.198.6.20` |
| **Command and Control** | `T1571` | Non-Standard Port | Metasploit/Meterpreter session over TCP port `4444` (`Frames 4003–4077`) |
| **Exfiltration** | `T1041` / `T1048` | Exfiltration Over C2 / Alternative Protocol | Zeus `POST /gt.php` (`4473 B`) and HTTP download of `unimportant.tar.gz` via `Wget` (`Frame 5304`) |

---

## 7. Remediation & Detection Engineering Recommendations

### Containment & Eradication
1. **Network Isolation:** Isolate both the Zeus-infected Windows 7 workstation (`172.16.0.109`) and the compromised web server (`172.16.0.108`) after completing full disk and memory acquisitions.
2. **Perimeter Blocking:** Block C2 IP `88.198.6.20` at the firewall/proxy and enforce strict egress filtering on the DMZ to block outbound/inbound connections on non-standard ports (including `TCP 4444`).
3. **Credential Rotation & Re-imaging:** Rotate MySQL/phpMyAdmin `root` credentials, WordPress account passwords (`Jsmith`), protected post passwords, and invalidate all active session cookies. Re-image `172.16.0.109` from a known-good baseline due to Zeus userland/browser injection persistence.

### Hardening
* **Restrict Admin Interfaces:** Remove `/pma/` (phpMyAdmin) and `/wp-admin/` from public internet exposure; gate administrative access behind VPN and MFA.
* **Enforce HTTPS (TLS):** Migrate all internal and external web applications (`development.wse.local`, phpMyAdmin) to TLS to prevent plaintext transmission of credentials and session cookies.
* **Decommission Legacy Software & Restrict Execution:** Upgrade EOL Ubuntu 10.04, Apache 2.2.14, and PHP 5.3.2; enforce read-only permissions for `www-data` on the web root and disable risky PHP functions (`exec`, `shell_exec`, `system`, `passthru`, `proc_open`).
* **Network Segmentation:** Separate user workstation VLANs from DMZ web servers to limit lateral exposure and credential reuse impact.

### Detection Engineering Ideas
* **Linux Auditd / EDR (Sigma):** Alert on web server processes (`apache2`, `nginx`, `httpd`, `php-fpm`) spawning shell interpreters (`sh`, `dash`, `bash`, `python`, `perl`, `nc`).
* **Network IDS (Suricata):**
  * Detect HTTP downloads containing double extensions (`\.jpg\.exe`, `\.pdf\.exe`).
  * Flag Zeus-style HTTP patterns (`GET /cf.bin`, high-entropy binary `POST /gt.php` payloads).
  * Detect cleartext Meterpreter TLV command strings (`stdapi_sys_config_sysinfo`, `stdapi_sys_config_getuid`, `stdapi_fs_file_expand_path`).
  * Alert on archive downloads (`.tar.gz`, `.zip`, `.sql`) from web roots using automated clients (`User-Agent: Wget/*` or `curl/*`).
