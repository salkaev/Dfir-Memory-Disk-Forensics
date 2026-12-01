# Lockdown-IIS-Compromise-&-AgentTesla-Investigation

**Incident Type:** IIS Web Shell Compromise / AgentTesla Infostealer  
**Status:** Completed  
**Date of Analysis:** 1 December 2026  
**Environment:** CyberDefenders – Lockdown Lab (simulated SOC/DFIR exercise)

## Executive Summary

During an investigation of network traffic (`capture.pcapng`), a Windows Server memory snapshot (`memdump.mem`), and a recovered executable (`updatenow.exe`), evidence of a multi-stage intrusion against an internal Microsoft IIS host (`10.0.2.15`) was uncovered. An external attacker (`10.0.2.4`) initiated rapid TCP SYN port scanning and HTTP service enumeration using **Nmap**, then probed exposed SMBv2 shares (`\\10.0.2.15\IPC$` and `\\10.0.2.15\Documents`). Taking advantage of write access to the web-accessible `Documents` share, the intruder uploaded an ASP.NET web shell (`shell.aspx`) and triggered it over HTTP, achieving remote code execution under the IIS Worker Process (`w3wp.exe`, PID `4332`) and establishing an outbound reverse shell to `10.0.2.4:4443`. To maintain persistence, `w3wp.exe` launched an unfamiliar executable (`updatenow.exe`) placed in the All Users Startup folder (`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\updatenow.exe`). Static inspection and threat intelligence correlation confirmed that `updatenow.exe` is a **UPX-packed AutoIt** binary belonging to the **AgentTesla** infostealer family, beaconing over SMTP (`TCP/587`) to `cp8nl[.]hyperhost[.]ua` (`185.174.175[.]187`). Full containment, credential rotation, webroot/SMB decoupling, and egress filtering are required.

## Investigation Workflow

The investigation followed a structured forensic approach:

1. **Network Reconnaissance Review** – inspect TCP and HTTP traffic in Wireshark to identify the attacker IP and enumeration tooling.  
2. **SMB & Web Shell Analysis** – correlate SMBv2 `Tree Connect` and file write activity with HTTP web shell execution.  
3. **Reverse Shell Tracking** – trace outbound C2 connections established immediately after web shell invocation.  
4. **Memory Forensics** – extract kernel context, process trees, and socket artifacts from `memdump.mem` using Volatility 3.  
5. **Static Malware Analysis** – inspect `updatenow.exe` in Detect It Easy (DIE) to determine language, structure, and packing.  
6. **Threat Intelligence Correlation** – pivot on file hashes via VirusTotal and MalwareBazaar to identify C2 infrastructure and malware family.  
7. **IoC Extraction & MITRE ATT&CK Mapping** – compile actionable indicators, map adversary techniques, and define remediation steps.

---

## 1. Network Reconnaissance & HTTP Enumeration

The investigation began by reviewing `capture.pcapng` in Wireshark to identify the initial reconnaissance phase targeting the IIS host (`10.0.2.15`). High-frequency TCP `SYN` packets from a single source IP targeted numerous destination ports with a fixed window size of `1024`, characteristic of an automated port scan.

![Figure 1 – TCP SYN port scan originating from 10.0.2.4](screenshots/syn_scan.png)  
*Figure 1 – Rapid-fire TCP `SYN` probes originating from `10.0.2.4` targeting ports `32771`, `1110`, `3889`, `54328`, `5440`, and `514` on `10.0.2.15`, revealing the attacker's origin IP.*

Filtering HTTP requests exposed targeted service enumeration against the IIS web server, directly identifying the scanning tool used by the intruder.

![Figure 2 – Nmap HTTP enumeration probe](screenshots/nmap_http.png)  
*Figure 2 – Packet `2140` shows `GET /nmaplowercheck1725947084 HTTP/1.1` from `10.0.2.4` to `10.0.2.15`, confirming the use of `nmap` for HTTP enumeration.*

---

## 2. SMB Share Abuse, Web Shell Deployment & Reverse Shell

Following initial reconnaissance, the attacker engaged the SMB service on `10.0.2.15`. After protocol negotiation, the session transitioned to SMBv2. Filtering with `smb2.cmd == 3` isolated consecutive `Tree Connect` requests exposing the first two shares probed on the host.

![Figure 3 – SMBv2 Tree Connect requests](screenshots/smb2_tree_connect.png)  
*Figure 3 – Consecutive SMBv2 `Tree Connect` requests from `10.0.2.4` to `\\10.0.2.15\IPC$` (packets `2629`, `2672`) and `\\10.0.2.15\Documents` (packet `2678`), both returning successful responses.*

Subsequent SMBv2 `Write Request` traffic showed the attacker planting an ASP.NET web shell (`shell.aspx`) inside the `Documents` share. Because this share mapped to a web-accessible IIS directory, the intruder triggered execution via HTTP.

![Figure 4 – HTTP execution of shell.aspx](screenshots/http_webshell.png)  
*Figure 4 – Packet `3573` records `GET /Documents/shell.aspx HTTP/1.1` from `10.0.2.4`, followed by `HTTP/1.1 200 OK` in packet `3583`, confirming server-side execution of the uploaded web shell.*

Immediately after `shell.aspx` executed (`t = 401.486s`), the IIS host initiated an outbound TCP connection from ephemeral port `49688` back to the attacker on a non-standard listening port (`4443`).

![Figure 5 – Outbound reverse shell callback on port 4443](screenshots/reverse_shell_4443.png)  
*Figure 5 – Starting at packet `3585` (`t = 401.496s`), `10.0.2.15:49688` completes a TCP handshake with `10.0.2.4:4443` and exchanges interactive reverse shell traffic.*

---

## 3. Memory Forensics – System Context, Persistence & Network Correlation

To verify host-side execution and persistence, `memdump.mem` was analyzed using Volatility 3. Running `windows.info` established the operating system build, capture timestamp, and kernel base address.

![Figure 6 – Volatility 3 windows.info output](screenshots/vol_windows_info.png)  
*Figure 6 – `windows.info` identifies a 64-bit Windows Server (`Major/Minor: 15.17763`) captured on `2024-09-10 06:14:13 UTC` with Kernel Base Address `0xf80079213000` and DTB `0x1aa000`.*

Reviewing the process hierarchy with `windows.pstree` and filtering for autostart locations revealed a persistence implant spawned outside the standard IIS stack.

![Figure 7 – Persistence implant in Startup folder](screenshots/vol_pstree_startup.png)  
*Figure 7 – `windows.pstree.PsTree` reveals `updatenow.exe` launched at `2024-09-10 06:08:23 UTC` from `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\updatenow.exe`. A secondary suspicious entry (`RegSvcs.exe`, PID `4200`) referencing `C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\update.exe` was also observed.*

Running `windows.netscan` correlated the reverse shell connection from the PCAP directly to the IIS Worker Process in memory.

![Figure 8 – Volatility 3 netscan artifact for w3wp.exe](screenshots/vol_netscan_w3wp.png)  
*Figure 8 – `windows.netscan` links the outbound TCPv4 socket `10.0.2.15:49688 -> 10.0.2.4:4443` (`CLOSED`, created `2024-09-10 05:49:51 UTC`) to `w3wp.exe` running under PID `4332`.*

---

## 4. Malware Sample Analysis & Threat Intelligence

Static inspection of the recovered persistence binary (`updatenow.exe`, `588.00 KiB` / `602,112 bytes`, `PE32`) was performed using **Detect It Easy (DIE) v4.0.0**.

![Figure 9 – Detect It Easy static inspection of updatenow.exe](screenshots/die_upx_autoit.png)  
*Figure 9 – DIE identifies `updatenow.exe` as a 32-bit compiled AutoIt (`3.XX`) executable packed with `UPX (3.91)` (`UPX0`/`UPX1` sections, `RWX` permissions, and empty IAT), used to hinder static analysis.*

Querying the sample's SHA256 hash (`c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f`) against sandbox network telemetry exposed outbound C2/exfiltration traffic over SMTP (`TCP/587`).

![Figure 10 – Sandbox IP traffic showing C2 FQDN](screenshots/vt_c2_traffic.png)  
*Figure 10 – Dynamic telemetry shows `updatenow.exe` contacting `185.174.175[.]187:587` (`cp8nl[.]hyperhost[.]ua`), consistent with SMTP-based credential exfiltration.*

Cross-referencing the hash on **MalwareBazaar** confirmed the final malware family attribution.

![Figure 11 – MalwareBazaar attribution to AgentTesla](screenshots/malwarebazaar_agenttesla.png)  
*Figure 11 – MalwareBazaar classifies the sample (`SHA256: c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f`) as **AgentTesla** (`14` vendor detections; imphash `fc6683d30d9f25244a50fd5357825e79`; first seen `2024-09-03 06:28:53 UTC`).*

---

## 5. Indicators of Compromise (IoC)

### Network Indicators

| Type | Value |
|------|-------|
| **Attacker IP (internal)** | `10.0.2.4` (Nmap scan, SMB upload, reverse shell listener) |
| **Victim IP (internal)** | `10.0.2.15` (compromised Windows Server / IIS host) |
| **Reverse Shell Port** | `TCP/4443` (`10.0.2.15:49688 -> 10.0.2.4:4443`) |
| **C2 Domain (FQDN)** | `cp8nl[.]hyperhost[.]ua` |
| **C2 IP & Port** | `185.174.175[.]187:587` (TCP / SMTP) |

### File & Hash Indicators

| Indicator / File Path | Description |
|-----------------------|-------------|
| `\\10.0.2.15\Documents\shell.aspx` | Uploaded ASP.NET web shell triggered via `/Documents/shell.aspx` |
| `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\updatenow.exe` | Persistence implant (UPX-packed AutoIt AgentTesla payload) |
| `c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f` | SHA256 of `updatenow.exe` |
| `54b22078651dcee13472858d706f886a34678b2e` | SHA1 of `updatenow.exe` |
| `d797600296ddbed4497725579d814b7e` | MD5 of `updatenow.exe` |
| `fc6683d30d9f25244a50fd5357825e79` | Imphash of `updatenow.exe` |

### Process & System Indicators

- **Compromised parent process**: `w3wp.exe` (PID `4332`) initiating outbound reverse shell on `TCP/4443` and spawning `updatenow.exe`
- **Kernel Base Address**: `0xf80079213000`
- **Additional suspicious process**: `RegSvcs.exe` (PID `4200`) referencing `C:\Users\admin\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\update.exe`

---

## 6. MITRE ATT&CK Mapping

| Technique | ID | Description |
|-----------|----|-------------|
| **Active Scanning: Scanning IP Blocks** | T1595.001 | Attacker (`10.0.2.4`) performed TCP SYN port scanning and Nmap HTTP enumeration against `10.0.2.15`. |
| **Network Share Discovery** | T1135 | Consecutive SMBv2 `Tree Connect` probes enumerated `IPC$` and `Documents` shares. |
| **Server Software Component: Web Shell** | T1505.003 | `shell.aspx` was uploaded to a web-accessible SMB share and invoked over HTTP for RCE. |
| **Boot or Logon Autostart Execution: Startup Folder** | T1547.001 | `updatenow.exe` was planted in the All Users `Startup` folder to survive reboots. |
| **Obfuscated Files or Information: Software Packing** | T1027.002 | `updatenow.exe` was packed with `UPX 3.91` to hinder static inspection. |
| **Non-Standard Port** | T1571 | `w3wp.exe` established an outbound reverse shell over `TCP/4443`. |
| **Application Layer Protocol: Mail Protocols** | T1071.003 | AgentTesla communicated with `cp8nl[.]hyperhost[.]ua` over SMTP (`TCP/587`). |

---

## 7. Conclusion & Recommendations

The investigation confirmed that an intruder (`10.0.2.4`) leveraged Nmap reconnaissance and an exposed, writable SMB share (`Documents`) mapped into Microsoft IIS to plant and execute `shell.aspx`. Code execution within `w3wp.exe` (PID `4332`) yielded an outbound reverse shell on `TCP/4443` and enabled the deployment of a UPX-packed AutoIt **AgentTesla** infostealer (`updatenow.exe`) into the All Users Startup directory, configured to exfiltrate credentials to `cp8nl[.]hyperhost[.]ua:587`. Because AgentTesla targets stored browser, email, and system credentials, the host must be treated as fully compromised.

**Recommended Actions:**

1. **Isolate the compromised host (`10.0.2.15`)** from the network to halt ongoing C2 communication and prevent lateral movement.
2. **Terminate unauthorized processes** (`updatenow.exe`, suspicious `RegSvcs.exe` instances, and rogue `w3wp.exe` worker pools) and remove `shell.aspx`, `updatenow.exe`, and `update.exe` from disk.
3. **Block external C2 indicators** (`185.174.175[.]187` and `cp8nl[.]hyperhost[.]ua`) at perimeter firewalls, proxies, and DNS sinkholes.
4. **Rotate all credentials** stored on or accessible from `10.0.2.15` (including local admin, service accounts, and application pool credentials) due to AgentTesla exposure.
5. **Decouple SMB shares from IIS webroots** so network shares never expose writable paths inside web-served directories.
6. **Harden IIS folder permissions** by disabling script execution (`Execute: None`) on non-application directories and enforcing least-privilege NTFS ACLs.
7. **Restrict SMB access** via host firewall rules and disable anonymous or unnecessary share enumeration (`IPC$` / `Documents`).
8. **Enforce strict egress filtering** on web servers, blocking outbound connections from `w3wp.exe` on non-standard ports (`4443`) and unauthorized SMTP ports (`25`, `465`, `587`).
9. **Deploy EDR/Sysmon detection rules** alerting on `w3wp.exe` spawning child processes, initiating outbound network connections, or writing executables to `Startup` folders.
