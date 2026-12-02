# HireMe-Windows-Disk-Forensics-&-Insider-Recruitment-Investigation

**Incident Type:** Windows Disk Forensics / Social Engineering & Insider Recruitment Investigation  
**Status:** Completed  
**Date of Analysis:** 2 December 2026  
**Environment:** CyberDefenders – HireMe Lab (Windows 10 Pro logical disk image `Horcrux.ad1`)

## Executive Summary

A forensic triage of a Windows 10 Pro workstation image (`Horcrux.ad1`, hostname `TOTALLYNOTAHACK`, OS Build `16299`, timezone `UTC`) belonging to local administrator `Karen` (`klovespizza@outlook.com`) uncovered evidence of illicit recruitment by a threat actor group operating under the alias **Alpaca Activists / TAAUSAI** (`taausai@gmail.com`). Analysis of Windows registry hives (`SOFTWARE`, `SYSTEM`, `SAM`), NTFS partition metadata, Google Chrome SQLite databases (`Web Data`, `History`), and the local Microsoft Outlook archive (`klovespizza@outlook.com.ost`) reconstructed the full chain of user activity and threat actor communications.

After Karen posted a job-seeking advertisement referencing ZIP code `19709`, a contact with initials `MS` reached out from `taausai@gmail.com` offering `$150,000` upfront to gain the trust of a target named `Bob` and compromise his machine. To coordinate and conceal activity, Karen downloaded and installed **Skype** (`Skype-8.41.0.54.exe`) alongside utility and anti-forensics tools (`timestomp.exe`, `HashTab_v6.0.0.34_Setup.exe`, `7z1900-x64.exe`) onto a secondary NTFS partition mounted as drive `A:` (`PacaLady`). Email threads also exposed a password-protected chat history archive (`pacalove`) and physical meeting coordinates (`27°22'50.10"N, 33°37'54.62"E`), which geolocate to the Desert Breath art installation near Hurghada, **Egypt**. Browser history further linked `AlpacaCare.docx` (last accessed `2019-03-17 21:52:20 UTC`) directly to `palominoalpacafarm.com`.

## Investigation Workflow

The investigation followed a structured Windows endpoint forensics methodology:

1. **Disk & Partition Triage** – inspect `Horcrux.ad1` in FTK Imager to enumerate NTFS partitions, local user profiles, and secondary volume files.  
2. **Windows Registry Forensics** – examine `SOFTWARE`, `SYSTEM`, and `SAM` hives in Registry Explorer to extract OS build metadata, hostname, timezone, mounted drive letters, installed applications, and local account properties.  
3. **Browser & Download Analysis** – query Chrome SQLite databases (`Web Data` autofill entries and `History` downloads/URLs) to uncover personal identifiers, download URLs, and anti-forensics utilities.  
4. **Email Archive Inspection** – review `klovespizza@outlook.com.ost` to reconstruct recruitment emails, financial incentives, operational tasking, and archive passwords.  
5. **OSINT Geolocation** – resolve meeting coordinates extracted from threat actor correspondence.  
6. **IoC Extraction & MITRE ATT&CK Mapping** – compile host/network indicators, classify observed techniques, and document containment recommendations.

---

## 1. System Profiling, OS Metadata & Disk Layout

The investigation began by loading `Horcrux.ad1` into **Exterro FTK Imager** to map the logical partition structure and identify local user profiles. The image contained two NTFS partitions: `Partition 2` (`32,216 MB`, system volume) and `Partition 3` (`3,122 MB`, labelled `PacaLady`). Inspecting `[root]\Users` on the primary partition revealed a single local user profile: `Karen`.

![Figure 1 – FTK Imager evidence tree showing local user Karen](screenshots/ftk_users_karen.png)  
*Figure 1 – `Horcrux.ad1` directory listing in FTK Imager identifying local user `Karen` (profile created `2019-01-26 19:40:23`, last modified/accessed `2019-03-22 23:40:49`) alongside secondary partition `Partition 3`.*

Exporting the `SOFTWARE` registry hive from `Windows\System32\config` and inspecting `SOFTWARE\Microsoft\Windows NT\CurrentVersion` in **Registry Explorer** established the operating system baseline.

![Figure 2 – SOFTWARE hive CurrentVersion metadata](screenshots/software_os_build.png)  
*Figure 2 – `SOFTWARE\Microsoft\Windows NT\CurrentVersion` confirms **Windows 10 Pro** (`ReleaseId: 1709`), OS Build Number `16299` (`BuildLabEx: 16299.15.amd64fre.rs3_release.170928-1534`), and `ProductId: 00331-10000-00001-AA821`.*

Next, the `SYSTEM` registry hive was examined to identify the host's network name (`SYSTEM\ControlSet001\Control\ComputerName\ComputerName`) and configured system timezone (`SYSTEM\ControlSet001\Control\TimeZoneInformation`).

![Figure 3 – ComputerName value in SYSTEM hive](screenshots/system_computername.png)  
*Figure 3 – `SYSTEM\ControlSet001\Control\ComputerName\ComputerName` identifies the workstation hostname as `TOTALLYNOTAHACK` (ignoring the default placeholder value `mnmsrvc`).*

![Figure 4 – TimeZoneInformation key in SYSTEM hive](screenshots/system_timezone_utc.png)  
*Figure 4 – `SYSTEM\ControlSet001\Control\TimeZoneInformation` confirms the machine's timezone is set to `UTC` (`Bias: 0`, `ActiveTimeBias: 0`).*

To determine the drive letter assigned to the secondary NTFS partition (`Partition 3` / `PacaLady`), `SYSTEM\MountedDevices` was analyzed.

![Figure 5 – MountedDevices key showing drive letter A:](screenshots/system_mounteddevices_a.png)  
*Figure 5 – `SYSTEM\MountedDevices` maps the primary system volume to `\DosDevices\C:`, the VMware SATA CD-ROM devices to `\DosDevices\D:`, and the secondary disk partition to `\DosDevices\A:`.*

The `SAM` registry hive (`SAM\Domains\Account\Users`) was also loaded into Registry Explorer to audit local accounts and password change timestamps (`Karen`'s administrator password was last changed on `2019-03-21 19:13:09 UTC`).

![Figure 6 – SAM registry hive user account table in Registry Explorer](screenshots/sam_user_accounts.png)  
*Figure 6 – Inspection of the `SAM\Domains\Account\Users` table in Registry Explorer displaying local system account records (`DefaultAccount` RID `503` and `WDAGUtilityAccount` RID `504`, password changed `2019-01-26 19:07:03 UTC`).*

---

## 2. Installed Software, Browser Artifacts & File System Triage

To profile installed applications and browser versions, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Google Chrome` was queried in Registry Explorer.

![Figure 7 – Google Chrome version in SOFTWARE Uninstall key](screenshots/software_chrome_version.png)  
*Figure 7 – Registry metadata confirms **Google Chrome** version `72.0.3626.121` installed on `2019-03-12` (`InstallDate: 20190312`).*

Keyword searching across the image in **Autopsy** surfaced references to the messaging application used by Karen (`Skype-8.41.0.54.exe`), archiving software (`7z1900-x64.exe`), and an Outlook offline mail store (`klovespizza@outlook.com.ost`).

![Figure 8 – Autopsy keyword search revealing Skype and Outlook OST artifacts](screenshots/autopsy_keyword_skype.png)  
*Figure 8 – Autopsy keyword search results across Partitions 2 and 3 exposing `Skype-8.41.0.54.exe`, `7z1900-x64.exe`, and `klovespizza@outlook.com.ost.FileSlack`.*

Exporting Chrome's SQLite `Web Data` database (`Users\Karen\AppData\Local\Google\Chrome\User Data\Default\Web Data`) and querying the `autofill` table in **DB Browser for SQLite** uncovered Karen's email address and the ZIP code used in her job-seeking post.

```sql
SELECT * FROM autofill;
```

![Figure 9 – Chrome Web Data autofill table in DB Browser for SQLite](screenshots/chrome_webdata_autofill.png)  
*Figure 9 – Chrome `autofill` records show `email: klovespizza@outlook.com`, `PostingTitle: Job Needed, 19709`, and `postal: 19709`.*

Analyzing Chrome's download history revealed the exact source URL for the Skype installer (`HostUrl`), corroborated the use of secondary drive `A:`, and exposed downloads of forensic/anti-forensics utilities including **`timestomp.exe`** (from `github.com/codejanus/ToolSuite`) and **`HashTab_v6.0.0.34_Setup.exe`**.

![Figure 10 – Chrome download history showing Skype HostUrl and timestomp.exe](screenshots/chrome_downloads_skype_url.png)  
*Figure 10 – Chrome download history identifies `A:\Skype-8.41.0.54.exe` downloaded from `https://download.skype.com/s4l/download/win/Skype-8.41.0.54.exe` on `2019-03-21 19:40:49 UTC` (`22:40:49 MSK`), alongside `A:\timestomp.exe`, `A:\HashTab_v6.0.0.34_Setup.exe`, `A:\antimalwaresetup.exe`, and `Alpaca-Care-for-Beginners.pdf`.*

Inspecting the file listing of Partition 3 (`A:` / `PacaLady`) in FTK Imager confirmed the presence of those installers alongside `AlpacaCare.docx` and `RandomDocuments-ChallengeII` archives, establishing the last-accessed timestamp of `AlpacaCare.docx`.

![Figure 11 – FTK Imager file listing of Partition 3 showing AlpacaCare.docx](screenshots/ftk_alpacacare_timestamps.png)  
*Figure 11 – Partition 3 (`A:`) root listing showing `AlpacaCare.docx` (`53,451` bytes) with `Date Accessed`, `Date Created`, and `Date Modified` all recorded as `2019-03-17 21:52:20 UTC` (`03/17/2019 09:52 PM`), along with `7z1900-x64.exe`, `Skype-8.41.0.54.exe`, `HashTab_v6.0.0.34_Setup.exe`, and `antimalwaresetup.exe`.*

Reviewing Karen's web browsing history identified the alpaca care website on which `AlpacaCare.docx` was based, as well as visits to `pastebin.com` and articles regarding `svchost.exe` malware.

![Figure 12 – Web browsing history highlighting palominoalpacafarm.com](screenshots/web_history_palomino.png)  
*Figure 12 – Browser history highlights `http://palominoalpacafarm.com/?p=105`, alongside `alpacainfo.com`, `pastebin.com`, `implbits.com/products/hashtab/`, and `fixedbyvonnie.com/2014/05/svchost-exe-virus-can-kill/`.*

---

## 3. Email Forensics (`klovespizza@outlook.com.ost`) & Geolocation Analysis

Inspecting Karen's Outlook offline store (`klovespizza@outlook.com.ost`) uncovered direct correspondence between `Karen Alice <klovespizza@outlook.com>` and `'Alpaca Activists' <taausai@gmail.com>` under the subject `RE: Interested in the job`.

![Figure 13 – Email from TAAUSAI contact MS referencing chat archive password](screenshots/ost_email_ms_pacalove.png)  
*Figure 13 – Email signed with initials `MS` stating *"Things didn't go as planned with Bob. I attached a copy of our chat history. The password is pacalove"*, followed by Karen's March 22, 2019 (`01:53`) reply agreeing to use the sent funds to fly to the meeting.*

Further messages in the thread revealed the financial inducement offered by TAAUSAI for the assignment.

![Figure 14 – Email confirming $150,000 upfront offer](screenshots/ost_email_150000.png)  
*Figure 14 – Karen expresses interest while questioning the `$150,000` upfront payment offered for someone *"who isn't too skilled on computers"*.*

The operational objective and in-person meeting location were explicitly detailed in the threat actor's instructions.

![Figure 15 – Operational instructions and meeting GPS coordinates](screenshots/ost_email_coordinates.png)  
*Figure 15 – Instructions from TAAUSAI: *"What we need you to do is gain his trust and then hack his machine. We will give you more information about this in person. Meet us here 27°22'50.10"N, 33°37'54.62"E"*.*

Resolving coordinates `27°22'50.10"N, 33°37'54.62"E` via geolocation lookup pinpointed the meeting site in Egypt.

![Figure 16 – Geolocation of coordinates to Hurghada, Egypt](screenshots/geolocation_egypt.png)  
*Figure 16 – Coordinates `27°22'50.10"N, 33°37'54.62"E` resolve to the **Desert Breath** sculpture in Hurghada, Red Sea Governorate, **Egypt**.*

---

## 4. Indicators of Compromise (IoC) & Forensic Artifacts

### Host & System Artifacts

| Type | Value |
|------|-------|
| **Evidence Image** | `Horcrux.ad1` (`Partition 2` `C:`, `Partition 3` `A:` / `PacaLady`) |
| **Hostname** | `TOTALLYNOTAHACK` |
| **OS & Build** | Windows 10 Pro (`1709`), Build `16299` |
| **Timezone** | `UTC` (`ActiveTimeBias: 0`) |
| **Administrator Account** | `Karen` (`klovespizza@outlook.com`, ZIP code `19709`) |
| **Installed Browser** | Google Chrome `72.0.3626.121` (installed `2019-03-12`) |

### Accounts, Communications & Operational Artifacts

| Type | Value |
|------|-------|
| **Suspect Email** | `klovespizza@outlook.com` (`Karen Alice`) |
| **Threat Actor Email / Alias** | `taausai@gmail.com` (`Alpaca Activists` / `TAAUSAI`, initials `MS`) |
| **Messaging Application** | Skype (`Skype-8.41.0.54.exe`) |
| **Chat Archive Password** | `pacalove` |
| **Financial Inducement** | `$150,000` upfront |
| **Meeting Coordinates / Country** | `27°22'50.10"N, 33°37'54.62"E` — Hurghada, **Egypt** |

### File, URL & Anti-Forensics Artifacts

| Artifact / URL | Description |
|----------------|-------------|
| `A:\AlpacaCare.docx` | Document (`53,451` bytes), last accessed `2019-03-17 21:52:20 UTC` |
| `http://palominoalpacafarm.com/?p=105` | Source domain browsed for `AlpacaCare.docx` |
| `https://download.skype.com/s4l/download/win/Skype-8.41.0.54.exe` | Skype installer HostUrl saved to `A:\Skype-8.41.0.54.exe` |
| `A:\timestomp.exe` | Anti-forensics timestamp manipulation utility (`github.com/codejanus/ToolSuite`) |
| `A:\HashTab_v6.0.0.34_Setup.exe` | File hashing shell extension (`implbits.com`) |
| `A:\antimalwaresetup.exe` | Downloaded via `2-spyware.com` / `safecart.com` / `plumbytes.com` |

---

## 5. MITRE ATT&CK Mapping

| Technique | ID | Description |
|-----------|----|-------------|
| **Phishing / Social Engineering Recruitment** | T1566 | Threat actor (`taausai@gmail.com`) used a fraudulent job offer and `$150,000` incentive to recruit `Karen` as a witting insider/operative against target `Bob`. |
| **Indicator Removal: Timestomp** | T1070.006 | Download of `timestomp.exe` from GitHub to `A:\timestomp.exe` indicates intent or capability to alter NTFS file timestamps. |
| **Ingress Tool Transfer** | T1105 | Multiple external utilities (`Skype-8.41.0.54.exe`, `timestomp.exe`, `HashTab`, `7-Zip`) were downloaded directly onto secondary partition `A:`. |
| **Archive Collected Data: Archive via Utility** | T1560.001 | Password-protected archive (`pacalove`) and `7z1900-x64.exe` used to package and exchange chat history. |
| **Web Services / Alternative Communication Channels** | T1102 | External communication and tasking conducted through personal Gmail/Outlook accounts, Skype, and visits to `pastebin.com`. |

---

## 6. Conclusion & Recommendations

The forensic examination of `Horcrux.ad1` established a clear narrative connecting host configuration, browser history, secondary partition activity, and Outlook email artifacts. Local administrator `Karen` (`TOTALLYNOTAHACK`) engaged with an external threat group (`TAAUSAI` / `Alpaca Activists`, contact `MS`) who offered `$150,000` upfront to compromise a target's system and arranged an in-person meeting in Hurghada, Egypt. The presence of `timestomp.exe` on secondary drive `A:` alongside encrypted chat archives (`pacalove`) further underscores operational security and anti-forensics awareness during the recruitment phase.

**Recommended Actions:**

1. **Preserve full chain of custody** for `Horcrux.ad1`, `klovespizza@outlook.com.ost`, and all secondary partition (`A:`) files, including NTFS `$MFT`, `$LogFile`, and `$UsnJrnl` records to detect any timestamp tampering performed by `timestomp.exe`.
2. **Extract and inspect the encrypted chat attachment** using recovered password `pacalove` and examine `RandomDocuments-ChallengeII` archives on drive `A:` for additional threat actor TTPs or target details.
3. **Audit NTFS `$STANDARD_INFORMATION` vs. `$FILE_NAME` timestamps** across drive `A:` and `C:\Users\Karen` to verify whether `AlpacaCare.docx` or other files were timestomped.
4. **Block and monitor threat actor indicators** (`taausai@gmail.com`, suspicious Pastebin transfers, and unauthorized remote/messaging software) across corporate mail gateways and EDR platforms.
5. **Investigate the `antimalwaresetup.exe` download** (`2-spyware.com` / `plumbytes.com`) and verify whether potentially unwanted or malicious software was executed on the workstation.
6. **Notify internal legal/HR and relevant stakeholders** regarding the targeted social engineering attempt against `Bob` and enforce strict controls against unauthorized tool downloads (`timestomp.exe`, personal cloud/mail clients) on managed endpoints.
