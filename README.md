# DFIR — Memory & Disk Forensics Portfolio

A curated collection of hands-on Digital Forensics and Incident Response (DFIR) investigations covering **Windows & Linux memory forensics**, **disk image analysis**, **network/PCAP correlation**, and **malware triage**. Each case includes step-by-step technical walkthroughs, extracted evidence screenshots, Indicators of Compromise (IoCs), MITRE ATT&CK mappings, and remediation recommendations.

---

## Repository Overview

| Metric | Details |
| :--- | :--- |
| **Total Investigations** | 11 Completed Cases |
| **Focus Areas** | Memory Forensics (Windows & Linux), Disk Forensics, Malware Triage, Network Forensics |
| **Platforms** | CyberDefenders, TryHackMe |
| **Core Tooling** | Volatility 3, Volatility 2.6, Wireshark, Autopsy, FTK Imager, Regipy, Detect It Easy (DIE), PE-bear, Hashcat, CyberChef, VirusTotal, MalwareBazaar |

---

## Investigations Index

| # | Case / Investigation | Focus Area | Platform / OS | Key Artifacts & Malware | Report |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | **Lockdown — IIS Compromise & AgentTesla** | Hybrid DFIR (PCAP + Memory + Malware) | Windows Server (IIS) | Nmap, SMBv2, `shell.aspx`, `w3wp.exe` reverse shell, UPX/AutoIt AgentTesla | [Read Report](./Lockdown-IIS-Compromise-&-AgentTesla-Investigation/README.MD) |
| 2 | **Windows Memory Forensics & Artifact Recovery** | Memory Forensics | Windows 7 SP1 x64 | SAM NTLM hash cracking, `ShutdownTime`, `conhost.exe` (`cmdscan`), TrueCrypt passphrase | [Read Report](./Windows-Memory-Forensics-&-Artifact-Recovery-Investigation/README.MD) |
| 3 | **AfricanFalls Lab** | Disk Forensics | Windows | FTK Imager, Autopsy, Chrome SQLite, Prefetch, Shellbags, EXIF GPS, SAM/NTLM | [Read Report](./AfricanFalls%20Lab/AfricanFalls%20Lab.md) |
| 4 | **AzurePot Lab** | Linux DFIR & Memory | Linux (Apache) | Crontab persistence, obfuscated droppers, UAC triage, Volatility 3 Linux | [Read Report](./AzurePot%20Lab/AzurePot%20Lab.md) |
| 5 | **BlackEnergy Lab** | Memory Forensics & Rootkits | Windows XP SP3 | Rootkit detection, `pslist`, `handles`, `ldrmodules`, unlinked DLLs (`svchost.exe`) | [Read Report](./BlackEnergy%20Lab/BlackEnergy%20Lab.md) |
| 6 | **Insider Lab** | Linux Disk Forensics | Linux | `auth.log`, `sudo`/privilege abuse, `.bash_history`, Mimikatz archive, `binwalk` | [Read Report](./Insider%20Lab/Insider%20Lab.md) |
| 7 | **Phishy Lab** | Memory Forensics | Windows 7 SP1 | Phishing document analysis, user file artifacts | [Read Report](./Phishy%20Lab/Phishy%20Lab.md) |
| 8 | **Ramnit Lab** | Memory Forensics & Malware | Windows | `ChromeSetup` trojan, C2 (`TCP/5202`), PE-bear, VirusTotal correlation | [Read Report](./Ramnit%20Lab/Ramnit%20Lab.md) |
| 9 | **RedLine Lab** | Memory Forensics & Infostealers | Windows | `oneetx.exe`, `malfind`, `tun2socks`/Outline VPN, C2 PHP endpoints | [Read Report](./RedLine%20Lab/RedLine%20Lab.md) |
| 10 | **Reveal Lab** | Memory Forensics | Windows | PowerShell `cmdline`, `rundll32.exe` (`T1218.011`), compromised user sessions | [Read Report](./Reveal%20Lab/Reveal%20Lab.md) |
| 11 | **Seized Lab** | Linux Memory Forensics | CentOS 7 | LiME, `ncat` reverse shell, `rc.local` persistence, kernel module (`sysemptyrect`), syscall hooks | [Read Report](./Seized%20Lab/Seized%20Lab.md) |

---

## Repository Structure

```text
Dfir-Memory-Disk-Forensics/
├── README.md
├── AfricanFalls Lab/
├── AzurePot Lab/
├── BlackEnergy Lab/
├── Insider Lab/
├── Lockdown-IIS-Compromise-&-AgentTesla-Investigation/
├── Phishy Lab/
├── Ramnit Lab/
├── RedLine Lab/
├── Reveal Lab/
├── Seized Lab/
└── Windows-Memory-Forensics-&-Artifact-Recovery-Investigation/
```

Each investigation directory contains:
- A structured Markdown report (`README.MD` or `<Lab Name>.md`) documenting the timeline, technical findings, IoCs, MITRE ATT&CK mapping, and remediation steps.
- A `screenshots/` folder with supporting forensic evidence.

---

## Core Tools & Methodologies

- **Memory Analysis:** Volatility 3 (`windows.info`, `pstree`, `netscan`, `malfind`, `hashdump`, `registry.printkey`, `truecrypt.Passphrase`, Linux plugins) & Volatility 2.6 (`cmdscan` for legacy Windows 7 console buffers).
- **Disk & Host Triage:** Autopsy, FTK Imager, Regipy, UAC (Unix-like Artifacts Collector), SQLite inspection, Prefetch & Shellbags analysis.
- **Network & Malware Triage:** Wireshark (TCP/HTTP/SMBv2), Detect It Easy (DIE), PE-bear, CyberChef, Hashcat, VirusTotal, MalwareBazaar.