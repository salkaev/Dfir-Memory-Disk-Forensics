# Windows-Memory-Forensics-&-Artifact-Recovery-Investigation

**Incident Type:** Memory Forensics / Credential & Artifact Recovery  
**Status:** Completed  
**Date of Analysis:** 1 December 2026  
**Environment:** TryHackMe – Memory Forensics Lab (Windows 7 SP1 x64 VMware `.vmem` snapshots)

## Executive Summary

During a forensic examination of three Windows 7 SP1 x64 memory snapshots acquired from a suspect workstation (`John`'s computer) — `Snapshot6_1609157562389.vmem`, `Snapshot19_1609159453792.vmem`, and `Snapshot14_1609164553061.vmem` — key credentials, system timeline artifacts, command-line history, and disk encryption secrets were recovered directly from volatile memory. Using Volatility 3, local SAM password hashes were extracted from the first snapshot, and the NT hash for user `John` (`47fbd6536d7868c873d5ea455f2fc0c9`) was cracked to reveal the plaintext password (`charmander999`). Analysis of the `SYSTEM` registry hive in the second snapshot determined the machine's last recorded shutdown timestamp (`2020-12-27 22:50:12 UTC`). Because Volatility 3 lacks full console-buffer plugin support for Windows 7 SP1, Volatility 2.6 (`cmdscan`) was used to inspect `conhost.exe` (PID `2488`) and recover `cmd.exe` command history showing the user writing `THM{You_found_me}` to `test.txt` before clearing the screen with `cls`. Finally, inspecting the third snapshot with Volatility 3's TrueCrypt plugin recovered the plaintext volume passphrase (`forgetmenot`) cached in kernel memory.

## Investigation Workflow

The investigation followed a structured memory forensics approach across all three snapshots:

1. **SAM Hash Extraction (`Snapshot6`)** – dump local user NT/LM hashes from registry hives in memory using Volatility 3 (`windows.hashdump`).  
2. **Offline Hash Cracking** – resolve the extracted NT hash for `John` to obtain the plaintext account password.  
3. **Registry Timeline Analysis (`Snapshot19`)** – query `ControlSet001\Control\Windows` via `windows.registry.printkey` to determine the last shutdown timestamp (`ShutdownTime`).  
4. **Console History Recovery (`Snapshot19`)** – fall back to Volatility 2.6 (`cmdscan`) to parse `conhost.exe` command buffers on Windows 7 SP1 and recover executed `cmd.exe` commands.  
5. **Encryption Passphrase Extraction (`Snapshot14`)** – scan volatile memory using `windows.truecrypt.Passphrase` to extract cached TrueCrypt credentials.  
6. **Artifact Compilation & MITRE ATT&CK Context** – organize recovered secrets, host indicators, and relevant defensive recommendations.

---

## 1. Credential Extraction – SAM Hashdump & Password Cracking

The investigation began with `Snapshot6_1609157562389.vmem` to recover local user credentials for `John`. Running Volatility 3's `windows.hashdump` plugin extracted the SAM database hashes directly from memory.

```bash
vol -f Snapshot6_1609157562389.vmem windows.hashdump
```

![Figure 1 – Volatility 3 windows.hashdump output on Snapshot6](screenshots/vol3_hashdump.png)  
*Figure 1 – `windows.hashdump` reveals four local accounts (`Administrator`, `Guest`, `John`, `HomeGroupUser$`). User `John` (RID `1001`) has NT hash `47fbd6536d7868c873d5ea455f2fc0c9`.*

The recovered NTLM hash was checked against precomputed lookup tables (CrackStation) to recover the plaintext password without lengthy brute-force iteration.

![Figure 2 – NTLM hash cracked via CrackStation](screenshots/crackstation_ntlm.png)  
*Figure 2 – Exact NTLM match confirming that `47fbd6536d7868c873d5ea455f2fc0c9` corresponds to the plaintext password `charmander999`.*

---

## 2. System Timeline – Last Shutdown Timestamp Recovery

To reconstruct host activity in `Snapshot19_1609159453792.vmem`, the `SYSTEM` registry hive was queried using `windows.registry.printkey` targeting the `ControlSet001\Control\Windows` key, which stores the `ShutdownTime` value.

```bash
vol -f Snapshot19_1609159453792.vmem windows.registry.printkey --key "ControlSet001\Control\Windows"
```

![Figure 3 – Volatility 3 registry printkey output for ControlSet001\Control\Windows](screenshots/vol3_shutdown_time.png)  
*Figure 3 – Querying `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Windows` (hive offset `0xf8a000024010`) shows the `ShutdownTime` (`REG_BINARY`) entry with Last Write Time `2020-12-27 22:50:12 UTC`.*

---

## 3. Console Command History Recovery (Volatility 2.6 Fallback)

Attempting to extract `cmd.exe` console history from `Snapshot19_1609159453792.vmem` in Volatility 3 (`2.28.2`) triggers a `NotImplementedError` because Windows 7 SP1 console buffer structures are not supported by Volatility 3's console plugins. Switching to **Volatility 2.6** (`cmdscan`) successfully parsed the `COMMAND_HISTORY` structures held by `conhost.exe` (PID `2488`).

![Figure 4 – Volatility 2.6 cmdscan output from conhost.exe](screenshots/vol2_cmdscan_history.png)  
*Figure 4 – `conhost.exe` (PID `2488`, `CommandHistory: 0x21e9c0`) retains seven executed `cmd.exe` commands, including `Cmd #1: echo THM{You_found_me} > test.txt` followed immediately by `cls` (`Cmd #2`) and directory navigation into `Users\John`.*

---

## 4. Disk Encryption Analysis – TrueCrypt Passphrase Extraction

In the third memory image (`Snapshot14_1609164553061.vmem`), Volatility 3's `windows.truecrypt.Passphrase` plugin was executed to check for mounted encrypted volumes and cached passphrases remaining in RAM.

```bash
vol -f Snapshot14_1609164553061.vmem windows.truecrypt.Passphrase
```

![Figure 5 – TrueCrypt passphrase recovered from Snapshot14](screenshots/vol3_truecrypt_passphrase.png)  
*Figure 5 – `windows.truecrypt.Passphrase` locates an 11-character TrueCrypt passphrase at memory offset `0xf8800512bee4`: `forgetmenot`.*

---

## 5. Recovered Forensic Artifacts

### Memory Snapshots Analyzed

| Snapshot File | Primary Artifact Recovered | Tool / Plugin Used |
|---------------|----------------------------|--------------------|
| `Snapshot6_1609157562389.vmem` | Local SAM NT hashes (`John` RID `1001`) | Volatility 3 (`windows.hashdump`) + CrackStation |
| `Snapshot19_1609159453792.vmem` | Last shutdown timestamp (`2020-12-27 22:50:12 UTC`) & CLI history | Volatility 3 (`windows.registry.printkey`), Volatility 2.6 (`cmdscan`) |
| `Snapshot14_1609164553061.vmem` | Cached TrueCrypt volume passphrase | Volatility 3 (`windows.truecrypt.Passphrase`) |

### Credentials & Secrets Recovered

| Type | Target / Context | Value |
|------|------------------|-------|
| **NT Hash** | Local user `John` (RID `1001`) | `47fbd6536d7868c873d5ea455f2fc0c9` |
| **Plaintext Password** | Local user `John` | `charmander999` |
| **TrueCrypt Passphrase** | Offset `0xf8800512bee4` (length `11`) | `forgetmenot` |
| **Recovered Flag / File Content** | `echo THM{You_found_me} > test.txt` | `THM{You_found_me}` |

### System & Process Artifacts

- **Registry Key**: `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Windows\ShutdownTime` (Hive offset `0xf8a000024010`, Last Write Time `2020-12-27 22:50:12 UTC`)
- **Console Host Process**: `conhost.exe` (PID `2488`, `Application: cmd.exe`, `CommandHistory: 0x21e9c0`, `ProcessHandle: 0x60`)
- **Additional Local Accounts Observed**: `Administrator` (RID `500`), `Guest` (RID `501`), `HomeGroupUser$` (RID `1002`, NT hash `91c34c06b7988e216c3bfeb9530cabfb`)

---

## 6. MITRE ATT&CK Context

| Technique | ID | Relevance to Observed Artifacts |
|-----------|----|---------------------------------|
| **OS Credential Dumping: Security Account Manager** | T1003.002 | Demonstrates how local SAM NT hashes stored in memory can be extracted and cracked offline when weak passwords are used. |
| **Command and Scripting Interpreter: Windows Command Shell** | T1059.003 | Execution of interactive `cmd.exe` commands (`echo ... > test.txt`, `dir`, `cd`) left forensic traces in `conhost.exe` memory buffers. |
| **Indicator Removal** | T1070 | Executing `cls` clears the visible console screen, but does not purge the underlying `COMMAND_HISTORY` buffer in RAM. |
| **Data Encrypted for Impact / Encrypted Volumes** | T1560 | Legacy disk encryption tools (TrueCrypt) leave recoverable passphrases in RAM while volumes remain mounted or cached. |

---

## 7. Conclusion & Recommendations

This investigation demonstrated end-to-end Windows memory forensics across multiple snapshots, recovering local account credentials (`charmander999`), system shutdown timing (`2020-12-27 22:50:12 UTC`), hidden command-line history (`echo THM{You_found_me} > test.txt`), and a cached TrueCrypt passphrase (`forgetmenot`). It also highlighted a practical DFIR reality: maintaining both **Volatility 3** and **Volatility 2.6** is essential when analyzing legacy Windows 7 systems, as certain structures (such as `conhost.exe` command history) still require Volatility 2 plugins.

**Recommended Security & DFIR Actions:**

1. **Enforce strong password policies** (minimum 14+ characters, complexity, and breached-password blacklists) so NTLM hashes cannot be resolved via lookup tables or standard wordlists.
2. **Enable Process Creation Auditing & Command-Line Logging** (Windows Event ID `4688` with command-line inclusion and Sysmon Event ID `1`) to retain command history centrally rather than relying on volatile `conhost.exe` buffers.
3. **Migrate off unsupported OS and encryption software** — replace legacy Windows 7 and discontinued TrueCrypt with actively maintained operating systems and modern full-disk encryption (BitLocker with TPM + PIN).
4. **Dismount encrypted volumes and lock/hibernate securely** when not in use to reduce the window during which encryption keys or passphrases reside in RAM.
5. **Restrict physical and hypervisor access** to VM snapshots (`.vmem` / `.vmsn`), as offline memory capture bypasses live OS access controls and enables full credential extraction.
6. **Maintain dual Volatility environments** (Volatility 3 for modern Windows 10/11/Server builds and containerized Volatility 2.6 for Windows 7/Server 2008 R2) in incident response workstations.
