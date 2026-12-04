# Incident Investigation Report: Trojanized Sysinternals Downloader & Persistent Service Implant

## Case Metadata

| Field | Details |
| :--- | :--- |
| **Investigation Name** | SysInternals Lab — Masqueraded Downloader & Persistence Analysis |
| **Evidence Source** | Windows Disk Image (`SysInternals.E01`), Registry Hives (`SYSTEM` / `Amcache.hve`) |
| **Compromised Account** | `IEUser` |
| **Threat Classification** | Trojan Downloader / Masquerading / Persistent Windows Service (`trojan.jaik/deyma`) |
| **Severity** | **High** |
| **Tools Used** | Autopsy, Eric Zimmerman's Registry Explorer (`AppCompatCache` & `Amcache`), VirusTotal |

---

## Executive Summary

A user attempted to download and run what appeared to be the legitimate Sysinternals tool suite. Upon execution, the expected utilities failed to launch, and the host subsequently experienced progressive performance degradation and unresponsiveness.

Forensic analysis of the disk image (`SysInternals.E01`) and Windows execution artifacts confirmed that the system was compromised by a trojanized downloader (`C:\Users\Public\Downloads\SysInternals.exe`, SHA-256: `72e6d1728a546c2f3ee32c063ed09fa6ba8c46ac33b0dd2e354087c1ad26ef48`). Immediately prior to execution, PowerShell commands under the `IEUser` profile disabled Windows Defender real-time protection, excluded the `C:` drive from scanning, disabled Windows Update via registry policy, and poisoned the Windows `hosts` file to redirect `www.sysinternals.com` and `www.malware430.com` to `192.168.15.10`.

Behavioral and threat intelligence enrichment revealed that `SysInternals.exe` (50/65 VirusTotal detections) uses XOR string obfuscation (`0x41`) to conceal its C2 infrastructure, retrieves a second-stage payload (`VMWareUpdate.exe`) saved as `C:\Windows\vmtoolsIO.exe`, establishes persistence by registering and starting an auto-start Windows service named `VMwareIOHelperService`, and fetches a legitimate decoy archive (`Hex2Dec.zip`) into `C:\Windows\Temp\`.

---

## Incident Timeline (Normalized to UTC)

> **Timezone Note:** Autopsy displayed NTFS timestamps in local workstation time (`MSK / UTC+3`). All timestamps below have been normalized to **UTC** to correlate accurately with `AppCompatCache` and `Amcache.hve`.

| Timestamp (UTC) | Artifact Source | Event Description |
| :--- | :--- | :--- |
| `2022-11-15 21:17:00` | NTFS / `PSReadLine` folder | `PSReadLine` directory modified under `C:\Users\IEUser\AppData\Roaming\Microsoft\Windows\PowerShell\`. |
| `2022-11-15 21:17:03` | `ConsoleHost_history.txt` | PowerShell commands executed to disable Windows Defender, exclude `C:`, disable Windows Update (`NoAutoUpdate = 1`), and hijack `www.malware430.com` and `www.sysinternals.com` to `192.168.15.10` in the `hosts` file. |
| `2022-11-15 21:18:51` | `AppCompatCache` (ShimCache) | `C:\Users\Public\Downloads\SysInternals.exe` recorded at Cache Entry Position `8` with execution flag `Yes` (Modified Time). |
| `2022-11-15 21:19:01` | `Amcache.hve` | Execution/inventory entry created for `c:\users\public\downloads\sysinternals.exe` (SHA-1: `fa1002b02fc5551e075ec44bb4ff9cc13d563dcf`, spoofed Publisher: `sysinternals, inc.`). |
| Post-Execution | Malware Behavior (VT) | Downloader retrieves `VMWareUpdate.exe` to `C:\Windows\vmtoolsIO.exe`, installs and starts persistent service `VMwareIOHelperService`, and downloads decoy `Hex2Dec.zip` to `C:\Windows\Temp\`. |

---

## Technical Investigation & Forensic Findings

### 1. Pre-Execution Defense Evasion & Hosts File Hijacking

Examination of the `SysInternals.E01` disk image in **Autopsy** uncovered PowerShell command history at:
`/Users/IEUser/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt` (Modified: `2022-11-16 00:17:03 MSK` / `2022-11-15 21:17:03 UTC`).

The recorded commands show deliberate defense impairment and local DNS redirection:

```powershell
Add-MpPreference -ExclusionPath 'C:'
Set-MpPreference -DisableRealtimeMonitoring $true
New-Item -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows -Name WindowsUpdate -Force
New-Item -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate -Name AU -Force
New-ItemProperty -Path HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU -Name NoAutoUpdate -PropertyType DWord -Value 1 -Force
Add-Content -Path $env:windir\System32\drivers\etc\hosts -Value "`n192.168.15.10`twww.malware430.com" -Force
Add-Content -Path $env:windir\System32\drivers\etc\hosts -Value "`n192.168.15.10`twww.sysinternals.com" -Force
```

**Key Takeaways:**
* **Security Tool Tampering:** Excluded the entire `C:` drive from Windows Defender and disabled real-time monitoring.
* **Update Suppression:** Created the `WindowsUpdate\AU` policy key with `NoAutoUpdate = 1` (DWORD) to prevent security patches.
* **Local DNS Hijacking:** Redirected both the C2 domain (`www.malware430.com`) and the legitimate vendor domain (`www.sysinternals.com`) to `192.168.15.10`, enabling malicious delivery under a trusted domain name.

![Autopsy PSReadLine History](screenshots/01-autopsy-psreadline-history.png)

---

### 2. Evidence of Execution & File Provenance (`AppCompatCache` & `Amcache.hve`)

Using **Eric Zimmerman's Registry Explorer**, Windows program execution artifacts were analyzed to confirm execution and obtain the binary's cryptographic hash.

* **`AppCompatCache` (ShimCache):** Confirmed the presence and execution of `C:\Users\Public\Downloads\SysInternals.exe` (Position `8`, Modified Time `2022-11-15 21:18:51 UTC`, `Executed: Yes`).

![AppCompatCache Evidence](screenshots/02-appcompatcache-sysinternals.png)

* **`Amcache.hve` (`Root\InventoryApplicationFile`):** Provided rich binary metadata and the SHA-1 hash:
  * **Timestamp:** `2022-11-15 21:19:01 UTC`
  * **Path:** `c:\users\public\downloads\sysinternals.exe`
  * **Product Name:** `sysinternals suite downloader` *(spoofed)*
  * **Publisher:** `sysinternals, inc.` *(spoofed — legitimate Sysinternals binaries are signed by Microsoft Corporation)*
  * **Version:** `2.0.0.1`
  * **SHA-1:** `fa1002b02fc5551e075ec44bb4ff9cc13d563dcf`

![Amcache InventoryApplicationFile](screenshots/03-amcache-sysinternals-sha1.png)

---

### 3. Threat Intelligence & Malware Triage

Querying the extracted SHA-1 hash on **VirusTotal** resolved to a 56.00 KB PE executable (`SysInternals.exe`, SHA-256: `72e6d1728a546c2f3ee32c063ed09fa6ba8c46ac33b0dd2e354087c1ad26ef48`) flagged by **50 / 65** security vendors under the threat label `trojan.jaik/deyma` (families: `jaik`, `deyma`, `usblim26`).

**Static & Behavioral Findings (VirusTotal Code Insights):**
* Uses **XOR-based string obfuscation (key `0x41`)** to conceal C2 URLs and file paths.
* Hides its console window upon execution and performs anti-analysis / environment checks (`checks-network-adapters`, `direct-cpu-clock-access`, `long-sleeps`, `checks-user-input`).
* Downloads a second-stage malicious executable to `C:\Windows\vmtoolsIO.exe`.
* Downloads a legitimate Sysinternals utility archive (`Hex2Dec.zip`) to `C:\Windows\Temp\Hex2Dec.zip` as a decoy/distraction artifact.

![VirusTotal Detection and Code Insights](screenshots/04-virustotal-detection-code-insights.png)

**Network Indicators (Contacted URLs):**
* **Malicious Payload Delivery:** `hxxp://www[.]malware430[.]com/html/VMWareUpdate.exe` (flagged by 3/92 vendors; resolved locally to `192.168.15.10` via the poisoned `hosts` file).
* **Decoy Utility Fetch:** `hxxps://download[.]sysinternals[.]com/files/Hex2Dec.zip` (0/93 detections).

![VirusTotal Contacted URLs](screenshots/05-virustotal-contacted-urls.png)

---

### 4. Persistence Mechanism & Service Masquerading

Sandbox behavioral telemetry revealed how the downloader achieves persistent, privileged execution while blending in with virtualization software. It spawns `cmd.exe` to install, start, and configure a spoofed VMware service:

```cmd
"C:\Windows\System32\cmd.exe" /C c:\Windows\vmtoolsIO.exe -install && net start VMwareIOHelperService && sc config VMwareIOHelperService start= auto
```

**Persistence Analysis:**
* **Masquerading:** The dropped binary (`C:\Windows\vmtoolsIO.exe`) and service name (`VMwareIOHelperService`) imitate legitimate VMware Tools components to evade casual inspection.
* **Auto-Start Configuration:** `sc config VMwareIOHelperService start= auto` ensures the malicious implant survives system reboots, explaining the persistent host slowdown reported by the user.

![MITRE T1059 Command Line Match](screenshots/06-virustotal-mitre-t1059-cmd.png)

![Processes Created Telemetry](screenshots/07-virustotal-processes-created.png)

---

## MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Observed Activity |
| :--- | :--- | :--- | :--- |
| **Execution** | `T1204.002` | User Execution: Malicious File | User executed trojanized `C:\Users\Public\Downloads\SysInternals.exe`. |
| **Execution** | `T1059.001` | Command and Scripting Interpreter: PowerShell | Execution of defense evasion and `hosts` tampering commands captured in `PSReadLine`. |
| **Execution** | `T1059.003` | Command and Scripting Interpreter: Windows Command Shell | Malware invoked `cmd.exe /C` to install, start, and configure the malicious service. |
| **Persistence** | `T1543.003` | Create or Modify System Process: Windows Service | Installed and set `VMwareIOHelperService` (`C:\Windows\vmtoolsIO.exe`) to `start= auto`. |
| **Defense Evasion** | `T1562.001` | Impair Defenses: Disable or Modify Tools | Added `C:` Defender exclusion, disabled Real-Time Monitoring, and set `NoAutoUpdate = 1`. |
| **Defense Evasion** | `T1027` | Obfuscated Files or Information | XOR-obfuscated (`0x41`) C2 URLs and file paths inside `SysInternals.exe`. |
| **Defense Evasion** | `T1036.005` | Masquerading: Match Legitimate Name or Location | Spoofed `SysInternals.exe` (`sysinternals, inc.`) and dropped `vmtoolsIO.exe` / `VMwareIOHelperService` inside `C:\Windows\`. |
| **Command and Control** | `T1105` | Ingress Tool Transfer | Downloaded second-stage `VMWareUpdate.exe` from `www.malware430.com` to `C:\Windows\vmtoolsIO.exe`. |
| **Impact / Manipulation** | `T1565.001` | Data Manipulation: Stored Data Manipulation | Appended rogue entries to `%WINDIR%\System32\drivers\etc\hosts` redirecting `www.sysinternals.com` and `www.malware430.com`. |

---

## Indicators of Compromise (IoCs)

### File & Hash Indicators

| Indicator Type | Value | Context |
| :--- | :--- | :--- |
| **SHA-1** | `fa1002b02fc5551e075ec44bb4ff9cc13d563dcf` | `SysInternals.exe` (extracted from `Amcache.hve`) |
| **SHA-256** | `72e6d1728a546c2f3ee32c063ed09fa6ba8c46ac33b0dd2e354087c1ad26ef48` | `SysInternals.exe` (56.00 KB, `trojan.jaik/deyma`) |
| **File Path** | `C:\Users\Public\Downloads\SysInternals.exe` | Initial trojanized downloader |
| **File Path** | `C:\Windows\vmtoolsIO.exe` | Second-stage malicious payload (`VMWareUpdate.exe`) |
| **File Path** | `C:\Windows\Temp\Hex2Dec.zip` | Decoy Sysinternals archive downloaded by malware |

### Host, Registry & Service Indicators

| Indicator Type | Value | Context |
| :--- | :--- | :--- |
| **Windows Service** | `VMwareIOHelperService` | Persistent malicious service configured with `start= auto` |
| **Registry Key** | `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU\NoAutoUpdate` = `1` | Disabled Windows Automatic Updates |
| **Hosts File Entries** | `192[.]168[.]15[.]10` → `www[.]malware430[.]com`, `www[.]sysinternals[.]com` | Local DNS redirection in `C:\Windows\System32\drivers\etc\hosts` |

### Network Indicators

| Indicator Type | Value | Context |
| :--- | :--- | :--- |
| **IP Address** | `192[.]168[.]15[.]10` | Rogue local/internal server mapped in `hosts` file |
| **Domain** | `www[.]malware430[.]com` | C2 / payload hosting domain |
| **URL** | `hxxp://www[.]malware430[.]com/html/VMWareUpdate.exe` | Second-stage payload download URL |

---

## Remediation & Detection Recommendations

### Containment & Eradication
1. **Isolate the Endpoint:** Quarantine the host from the network to prevent further C2 communication or lateral movement toward `192.168.15.10`.
2. **Stop & Remove Persistence:** Terminate `vmtoolsIO.exe`, stop and delete `VMwareIOHelperService` (`sc stop VMwareIOHelperService && sc delete VMwareIOHelperService`), and remove `C:\Windows\vmtoolsIO.exe`, `C:\Users\Public\Downloads\SysInternals.exe`, and `C:\Windows\Temp\Hex2Dec.zip`.
3. **Restore Security Controls:** Remove the `C:` Windows Defender exclusion, re-enable Real-Time Monitoring (`Set-MpPreference -DisableRealtimeMonitoring $false`), delete the rogue `NoAutoUpdate` registry policy, and clean unauthorized entries from `C:\Windows\System32\drivers\etc\hosts`.
4. **Full Reimage & Credential Rotation:** Given system-level Defender tampering and unverified second-stage actions of `vmtoolsIO.exe`, reimage the workstation from a known-good golden image and rotate `IEUser` credentials.

### Detection Engineering Opportunities
* **Defender Tampering (PowerShell Event ID `4104` / Sysmon Event ID `1`):** Alert on `Add-MpPreference` with broad drive exclusions (`C:`, `\`) or `Set-MpPreference -DisableRealtimeMonitoring $true`.
* **Hosts File Modification (Sysmon Event ID `11`):** Monitor non-administrative or script-based writes to `*\System32\drivers\etc\hosts`.
* **Suspicious Service Creation & Masquerading (Security `7045` / Sysmon `1`):** Alert on `sc.exe config` or `net.exe start` chained via `cmd.exe /C` referencing executables directly inside `C:\Windows\` (such as `vmtoolsIO.exe`) that lack a valid Microsoft/VMware digital signature.
