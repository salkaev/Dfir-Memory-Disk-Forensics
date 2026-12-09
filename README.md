# DFIR: Memory, Disk & Network Forensics Portfolio

A collection of **17 hands-on Digital Forensics and Incident Response (DFIR) investigations** covering Windows and Linux memory dumps, disk images, UAC collections, and network traffic (PCAP). Each write-up documents the full triage workflow: evidence verification, artifact correlation, timeline reconstruction, indicator extraction, and attack-chain mapping.

## Scope & Core Competencies

* **Memory Forensics (Windows & Linux):** Process hierarchy analysis, injected code and unlinked DLL detection (`malfind`, `ldrmodules`), kernel rootkit / syscall hook identification, network socket recovery, credential & TrueCrypt artifact extraction.
* **Disk & Host Forensics:** Windows Registry hives (`SAM`, `SYSTEM`, `SOFTWARE`), execution artifacts (`Prefetch`, `AppCompatCache`, `Amcache`, `ShellBags`, `PSReadLine`), browser/email artifacts (Chrome SQLite, Outlook `.ost`), Linux logs (`auth.log`, Apache logs, `bash_history`, `crontab`), and UAC triage packages.
* **Network Forensics & Malware Triage:** PCAP reconstruction (HTTP webshells, SMB/FTP transfers, Meterpreter & C2 channels), payload decoding, static binary inspection, and Threat Intelligence enrichment.

## Primary Toolkit

| Category | Tools |
| :--- | :--- |
| **Memory Analysis** | Volatility 2, Volatility 3, LiME, `strings` |
| **Disk & Artifacts** | Autopsy, FTK Imager, Regipy, Binwalk, UAC |
| **Network & Traffic** | Wireshark, PCAP stream & HTTP object extraction |
| **Malware & Credentials** | Hashcat, Impacket (`secretsdump`), Detect It Easy, PE-bear, CyberChef, VirusTotal, MalwareBazaar |

## Investigations Index

| # | Investigation | Platform / Domain | Key Focus & Artifacts | Report |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **AfricanFalls** | Windows Disk | Registry transaction logs, Prefetch, ShellBags, Chrome/FileZilla, EXIF GPS, SAM/NTLM cracking | [Write-up](./AfricanFalls%20Lab/AfricanFalls%20Lab.md) |
| 2 | **AzurePot** | Linux Disk, UAC & Memory | Apache logs, obfuscated dropper, `crontab`, UAC `/proc` & `lsof`, Volatility 3 Linux | [Write-up](./AzurePot%20Lab/AzurePot%20Lab.md) |
| 3 | **BlackEnergy** | Windows Memory | Windows XP SP3 rootkit, driver handles, unlinked DLL modules (`ldrmodules`) | [Write-up](./BlackEnergy%20Lab/BlackEnergy%20Lab.md) |
| 4 | **Hacked** | Linux Disk | Drupal compromise, PHP Meterpreter reverse shell, `auth.log`, unauthorized account & `sudoers` | [Write-up](./Hacked%20Lab/README.md) |
| 5 | **HireMe** | Windows Disk | Insider recruitment case, Outlook `.ost`, Chrome WebData/downloads, Registry, geolocation | [Write-up](./HireMe-Windows-Disk-Forensics-&-Insider-Recruitment-Investigation/README.MD) |
| 6 | **Honeybot** | Network (PCAP) | SMB exploit traffic, bindshell over FTP, attacker OSINT, binary extraction & VT triage | [Write-up](./Honeybot%20Lab/README.MD) |
| 7 | **Insider** | Linux Disk | Insider threat, cleared Apache logs, `bash_history`, `auth.log` privilege escalation, Binwalk | [Write-up](./Insider%20Lab/Insider%20Lab.md) |
| 8 | **Lockdown** | Windows Memory & Network | IIS webshell, reverse shell, AgentTesla (UPX/AutoIt), Volatility `netscan`/`pstree` | [Write-up](./Lockdown-IIS-Compromise-&-AgentTesla-Investigation/README.MD) |
| 9 | **Mrgamer** | Linux Disk | Log4j RCE (`Log4jRCE`), Minecraft artifacts, ZeroTier, CyberChef payload decoding | [Write-up](./Mrgamer%20Lab/README.MD) |
| 10 | **Phishy** | Windows Forensics | Windows 7 SP1 phishing document investigation | [Write-up](./Phishy%20Lab/Phishy%20Lab.md) |
| 11 | **Ramnit** | Windows Memory & Malware | Unsigned `ChromeSetup` dropper, C2 traffic, PE-bear header inspection, VT enrichment | [Write-up](./Ramnit%20Lab/Ramnit%20Lab.md) |
| 12 | **RedLine** | Windows Memory | RedLine Stealer (`oneetx`), `malfind`, Outline VPN / `tun2socks`, C2 PHP URLs | [Write-up](./RedLine%20Lab/RedLine%20Lab.md) |
| 13 | **Reveal** | Windows Memory | PowerShell execution chain, `rundll32` proxy execution (MITRE `T1218.011`) | [Write-up](./Reveal%20Lab/Reveal%20Lab.md) |
| 14 | **Seized** | Linux Memory | CentOS 7 LiME dump, `ncat` listener, `rc.local` persistence, LKM rootkit & syscall hook | [Write-up](./Seized%20Lab/Seized%20Lab.md) |
| 15 | **Sysinternals** | Windows Disk | `PSReadLine` history, `AppCompatCache`, `Amcache` SHA-1, MITRE `T1059` triage | [Write-up](./Sysinternals%20Lab/README.md) |
| 16 | **Windows Memory & Artifact Recovery** | Windows Memory | `cmdscan` history, SAM `hashdump`, NTLM cracking, TrueCrypt passphrase recovery | [Write-up](./Windows-Memory-Forensics-&-Artifact-Recovery-Investigation/README.MD) |
| 17 | **l337 s4uc3** | Network & Linux Memory | Zeus banking trojan, WordPress/phpMyAdmin compromise, PHP Meterpreter, Volatility 3 | [Write-up](./l337%20s4uc3%20Lab/README.md) |

## Repository Structure

Each lab directory contains the full investigation report in Markdown along with numbered evidence screenshots inside its `screenshots/` subfolder.