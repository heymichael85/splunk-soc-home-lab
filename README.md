# Splunk SOC Home Lab

A small SOC pipeline built from scratch: a Windows endpoint generates logs, Splunk Enterprise collects them, and SPL detections catch simulated MITRE ATT&CK attacks. Built to practice the analyst workflow end to end — run an attack, find it in the logs, write a detection, and alert on it.

**What it demonstrates:**
- Deploying and configuring Splunk Enterprise and a Universal Forwarder
- Endpoint telemetry with Sysmon and Windows Event Logs
- Simulating MITRE ATT&CK techniques with Atomic Red Team
- Writing SPL detections and scheduled alerts mapped to ATT&CK, including a defense-in-depth finding where an attack was blocked before it ever generated a log

## Lab environment

All machines run in VMware Workstation on one host. Each VM has a NAT adapter for internet access and a second adapter on an isolated host-only network (VMnet2, `192.168.56.0/24`) for lab traffic.

| VM | Role | OS | Resources |
| --- | --- | --- | --- |
| splunkvm | Splunk Enterprise server | Ubuntu Server | 2 vCPU, 4 GB RAM, 60 GB disk |
| windows victim | Log source and attack target | Windows 10/11 evaluation | 2 vCPU, 4 GB RAM, 50 GB disk |
| kali | Attacker | Kali Linux | 2 vCPU, 2 GB RAM, 30 GB disk |

**Tools:** Splunk Enterprise, Splunk Universal Forwarder 10.9, Sysmon with a community configuration, Splunk Add-ons for Microsoft Windows and Sysmon, Atomic Red Team, CrackMapExec.

![VMware library](screenshots/01-vmware-library.png)

![VMnet2 host-only network configuration](screenshots/02-vmnet2-config.png)

## Data pipeline

Logs flow from the Windows VM to Splunk in four steps:

1. **Sysmon** records process creation, network connections and registry changes into the `Microsoft-Windows-Sysmon/Operational` event log.
2. The **Universal Forwarder** reads the Security, System, Sysmon and Microsoft Defender logs, as defined in `inputs.conf`.
3. It sends them over TCP port 9997 to the Splunk server on the lab network.
4. Splunk stores them in two indexes: `wineventlog` (Security, System and Defender) and `sysmon`.

`inputs.conf` on the forwarder:

```ini
[WinEventLog://Security]
index = wineventlog
disabled = 0

[WinEventLog://System]
index = wineventlog
disabled = 0

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
index = sysmon
renderXml = true
disabled = 0

[WinEventLog://Microsoft-Windows-Windows Defender/Operational]
index = wineventlog
disabled = 0
```

![Test-NetConnection to port 9997 succeeding](screenshots/03-port-9997-test.png)

![index=sysmon search returning events](screenshots/04-sysmon-events-in-splunk.png)

## Detections summary

| Technique | ID | Data source | Detection idea | Status |
| --- | --- | --- | --- | --- |
| Scheduled task persistence | T1053.005 | Sysmon EventCode 1 | `schtasks.exe` with `/create` | Done |
| Password spraying | T1110.003 | Security EventCode 4625 | Many failed logons from one source | Done |
| Account creation | T1136.001 | Security EventCode 4720 | New local account created | Done |
| Registry run key persistence | T1547.001 | Sysmon EventCode 13 | Writes to Run keys | Done, tuned |
| PowerShell execution | T1059.001 | Sysmon EventCode 1 | Encoded or hidden PowerShell | Done |
| Credential dumping | T1003.001 | Sysmon EventCode 10 | Access to `lsass.exe` | Blocked by OS protections before any event was generated (see Detection 6) |
| Defender disabled or weakened | T1685 | Defender EventCodes 5001, 5007 | Real-time protection off, or a protection setting or exclusion changed | Done |
| LSA Protection changed | T1685 | Sysmon EventCode 13 | Writes to `RunAsPPL` | Done |

SPL for each detection lives in [`detections/`](detections/).

## Detection 1: scheduled task persistence (T1053.005)

Fires when `schtasks.exe` creates a scheduled task — a common way attackers keep access after a reboot.

**Attack simulated:**
```powershell
Invoke-AtomicTest T1053.005 -TestNumbers 1
```

**Evidence:** Sysmon EventCode 1 shows `schtasks.exe` launched by `cmd.exe` with the full command line, including the task name and trigger.

**Detection:** [`detections/T1053.005_scheduled_task.spl`](detections/T1053.005_scheduled_task.spl)

**Alert settings:** scheduled every 5 minutes, time range last 15 minutes, triggers once when results > 0, severity Medium.

**False positives:** administrators and software installers also create scheduled tasks. Tuning ideas: exclude known-good parent processes, alert only on tasks run from user-writable paths like `AppData` or `Temp`.

![Sysmon event showing the /create command line](screenshots/05-schtasks-create-event.png)

![Saved alert configuration](screenshots/06-alert-settings.png)


![Triggered alert for scheduled task creation](screenshots/07-triggered-alerts.png)

## Detection 2: password spray (T1110.003)

Fires when one source IP generates multiple failed logons against different accounts in a short window — the pattern of a password spray, as opposed to a single account being brute-forced.

**Attack simulated:** from the Kali VM, a single guessed password tried against three local accounts.
```bash
crackmapexec smb 192.168.56.20 -u users.txt -p 'Password123!' --continue-on-success
```

**Evidence:** Security EventCode 4625 (failed logon), one event per account, each showing the source IP of the Kali VM.

**Detection:** [`detections/T1110.003_password_spray.spl`](detections/T1110.003_password_spray.spl)

**Alert settings:** scheduled every 5 minutes, time range last 15 minutes, triggers once when results > 0, severity Medium.

**False positives:** a user who forgets their password across several shared-service accounts, or a misconfigured service account. Tuning ideas: raise the account threshold for production (this lab uses `> 2` with only three test accounts; a real environment would use something like `> 5`), exclude known service accounts and IT admin source IPs.


![Raw failed logon events](screenshots/08-4625-events.png)

![Triggered alert for password spray](screenshots/09-password-spray-alert-fired.png)

## Detection 3: account creation (T1136.001)

Fires when a new local account is created — attackers use this to keep a foothold that doesn't depend on a compromised user's credentials.

**Attack simulated:**
```powershell
Invoke-AtomicTest T1136.001 -TestNumbers 4
```

**Evidence:** Security EventCode 4720 shows the new account name and the account that created it.

**Detection:** [`detections/T1136.001_account_creation.spl`](detections/T1136.001_account_creation.spl)

**Alert settings:** scheduled every 5 minutes, time range last 15 minutes, triggers once when results > 0, severity Medium.

**False positives:** IT provisioning new accounts, or installers that create local service accounts. Tuning ideas: exclude known provisioning tools, alert only on accounts created outside business hours or by unexpected parent processes.

![Raw account creation event](screenshots/10-4720-account-created.png)

![Triggered alert for account creation](screenshots/11-account-creation-alert-fired.png)

## Detection 4: registry run key persistence (T1547.001)

Fires when a process writes to a Run registry key — a common way malware configures itself to launch at every login.

**Attack simulated:**
```powershell
Invoke-AtomicTest T1547.001 -TestNumbers 1
```

**Issue I hit:** after I ran the test, the EventCode 13 events didn't show up in Splunk. The Universal Forwarder wasn't sending the Sysmon log because its service account didn't have permission to read it. Adding `NT SERVICE\SplunkForwarder` to the local Event Log Readers group fixed it, and the events came through. The lesson: when a search returns nothing, confirm the logs are arriving before changing the query.

**Evidence:** Sysmon EventCode 13 (registry value set) shows `reg.exe` writing a value named "Atomic Red Team" under `...CurrentVersion\Run`, pointing to `C:\Path\AtomicRedTeam.exe`.

**Detection:** [`detections/T1547.001_registry_run_key.spl`](detections/T1547.001_registry_run_key.spl)

**Alert settings:** scheduled every 5 minutes, time range last 15 minutes, triggers once when results > 0, severity Medium.

**False positives:** Microsoft Edge writes its own auto-launch entry to the Run key, and that kept triggering this alert during normal use with no attack running. All three events in a 24-hour check were Edge.

**Tuning:** the search now skips an event only when the program path, the registry value name and the launched command all match Edge. Excluding anything with "Microsoft" in its path would have been simpler, but an attacker could get past that just by choosing a matching folder name.

**Retest:** I ran the attack again after tuning. The search returned only the `reg.exe` event and skipped an Edge event from the same 15-minute window.

![Registry run key events before tuning, including the Edge false positives](screenshots/12-run-key-events.png)

![Triggered alert for registry run key persistence](screenshots/13-run-key-alert-fired.png)

![Tuned search returning only the simulated attack](screenshots/26-run-key-tuned.png)

## Detection 5: encoded PowerShell execution (T1059.001)

Fires on PowerShell invoked with an encoded command — a common way attackers obscure what a script actually does from casual inspection.

**Attack simulated:**
```powershell
Invoke-AtomicTest T1059.001 -TestNumbers 15
```
(Test 15 runs locally with no download, unlike test 1 for this technique, which attempts to fetch Mimikatz and gets blocked by Defender.)

**Evidence:** Sysmon EventCode 1 shows `powershell.exe` launched with an `-EncodedCommand` (`-E`) argument and the full parameter variation used.

**Detection:** [`detections/T1059.001_encoded_powershell.spl`](detections/T1059.001_encoded_powershell.spl)

**Alert settings:** scheduled every 5 minutes, time range last 15 minutes, triggers once when results > 0, severity Medium.

**False positives:** some legitimate admin scripts and software installers use encoded PowerShell commands. Tuning ideas: baseline which parent processes and script paths normally use encoding, decode the base64 command automatically in the search for faster triage.

![Sysmon event showing the -EncodedCommand argument](screenshots/14-encoded-powershell-event.png)

![Triggered alert for encoded PowerShell execution](screenshots/15-powershell-alert-fired.png)

## Detection 6: credential dumping from LSASS (T1003.001) — blocked by OS protections

This one didn't end in a Splunk alert, and that's the finding worth recording: on this host, LSASS credential dumping was prevented by layered Windows protections before any technique reached a point where Sysmon could log it. Three attempts were made, each stopped at a different layer.

**Attempt 1 — `comsvcs.dll` minidump (Atomic test 2):**
```powershell
Invoke-AtomicTest T1003.001 -TestNumbers 2
```
Blocked by **Microsoft Defender real-time protection** before the process even started ("Access is denied" calling `Process.Start()`, with a Defender "Threats found" notification). No process creation event reached Sysmon at all.

**Attempt 2 — LSASS dump via `rdrleakdiag.exe` (Atomic test 13):**
```powershell
Invoke-AtomicTest T1003.001 -TestNumbers 13
```
Blocked even earlier, by **AMSI** (Antimalware Scan Interface), which flagged the PowerShell script content itself before execution: "This script contains malicious content and has been blocked by your antivirus software."

**Attempt 3 — ProcDump-based dump (Atomic test 9), with Defender's real-time protection deliberately disabled for this test:**
```powershell
Set-MpPreference -DisableRealtimeMonitoring $true
Invoke-AtomicTest T1003.001 -TestNumbers 9 -GetPrereqs
Invoke-AtomicTest T1003.001 -TestNumbers 9
```
With Defender out of the way, ProcDump actually ran and attempted to open a handle to `lsass.exe`, but Windows itself denied it: `Error opening lsass.exe (836): Access is denied. (0x00000005, 5)`. This is **LSA Protection (PPL — Protected Process Light)**, confirmed enabled and UEFI-locked on this host:
```powershell
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL
# RunAsPPL    REG_DWORD    0x2
```
A value of `0x2` means LSA Protection is enforced via a UEFI variable, not just the registry — which can't be disabled with a simple registry edit and reboot, and is itself a meaningful security property.

**Splunk check** (confirms no detection was possible, because no telemetry was generated): [`detections/T1003.001_lsass_check.spl`](detections/T1003.001_lsass_check.spl) — returned 0 events across all three attempts.

**Why this matters:** a SOC detection search is only ever the last line of defense. Here, Defender's real-time scanning, AMSI, and the OS's own LSA Protection each independently stopped the technique before it could reach LSASS, so no Sysmon-based alert was needed. Real-time protection was re-enabled immediately after testing.

![Defender "Threats found" notification from attempt 1](screenshots/16-defender-threat-blocked.png)

![AMSI block message from attempt 2](screenshots/17-amsi-block.png)

![ProcDump's "Access is denied" output from attempt 3](screenshots/18-procdump-access-denied.png)

![LSA Protection (RunAsPPL = 0x2) confirmed via registry query](screenshots/19-lsa-protection-ppl-registry.png)

## Detection 7: Defender disabled or weakened (T1685)

Detection 6 depends on Defender and LSA Protection staying on, so Detections 7 and 8 watch the protections themselves. This one fires when Defender's real-time protection is turned off, or when a protection setting or exclusion changes.

**Attack simulated:** turned real-time protection off for 10 seconds, then added and removed a harmless folder exclusion.

```powershell
Set-MpPreference -DisableRealtimeMonitoring $true
Start-Sleep 10
Set-MpPreference -DisableRealtimeMonitoring $false

Add-MpPreference -ExclusionPath "C:\LabTest"
Start-Sleep 10
Remove-MpPreference -ExclusionPath "C:\LabTest"
```

**Evidence:** Defender EventCode 5001 recorded real-time protection being disabled. EventCode 5007 recorded the `C:\LabTest` exclusion being added and removed.

**Detection:** [`detections/T1685_defender_disabled_or_weakened.spl`](detections/T1685_defender_disabled_or_weakened.spl)

**Alert settings:** scheduled every 5 minutes, time range last 15 minutes, triggers once when results > 0, severity High.

**Result:** the alert fired on its next scheduled run.

**Tuning:** before I changed anything, Defender had already logged 18 EventCode 5007 events in 15 minutes. The ones I reviewed were its own housekeeping, such as `WdConfigHash` and `ServiceStartStates`. Alerting on every 5007 would bury the real signal, so the search keeps only changes to protection settings and exclusions.

**False positives:** administrators adding approved exclusions, or troubleshooting that turns protection off for a short time.

![Defender events reaching Splunk, mostly routine 5007 changes](screenshots/20-defender-events-in-splunk.png)

![EventCode 5001 showing real-time protection disabled](screenshots/21-defender-disabled-event.png)

![EventCode 5007 showing the test exclusion added and removed](screenshots/22-defender-exclusion-event.png)

![Triggered Alerts showing the Defender alert at High severity](screenshots/23-defender-alert-fired.png)

## Detection 8: LSA Protection registry value modified (T1685)

Fires when a process writes to `RunAsPPL`, the registry value that controls LSA Protection.

**Attack simulated:** wrote the existing value (`2`) back to the key, which creates the same type of event without weakening the host.

```powershell
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL /t REG_DWORD /d 2 /f
```

**Evidence:** Sysmon EventCode 13 shows `reg.exe` writing `DWORD (0x00000002)` to `RunAsPPL`.

**Detection:** [`detections/T1685_lsa_protection_modified.spl`](detections/T1685_lsa_protection_modified.spl)

**Alert settings:** scheduled every 5 minutes, time range last 15 minutes, triggers once when results > 0, severity High.

**Result:** the alert fired on its next scheduled run.

**Limitation:** this catches writes to the value. Deleting the value is a different Sysmon event (EventCode 12), which I haven't tested yet.

![Sysmon EventCode 13 showing the RunAsPPL write](screenshots/24-lsa-runasppl-event.png)

![Triggered Alerts showing the LSA Protection alert at High severity](screenshots/25-lsa-alert-fired.png)

## Troubleshooting notes

Issues hit while building this, and the fixes:

- **Splunk refused to run as root:** newer versions require a dedicated `splunk` user. Created one, gave it ownership of `/opt/splunk`, started Splunk with `sudo -u splunk`.
- **Sysmon events missing in Splunk while Security and System logs arrived:** the forwarder's service account couldn't read the Sysmon log. Adding `NT SERVICE\SplunkForwarder` to the local Event Log Readers group fixed it.
- **Atomic Red Team install failed:** PowerShell's execution policy blocked scripts. Allowed them for the current session only (`Set-ExecutionPolicy Bypass -Scope Process -Force`), needed on every new PowerShell window.
- **VMs repeatedly ended up with only one usable network adapter, or both adapters on the same network:** the second adapter has to be added/fixed in VMware with the VM powered off, and set explicitly to NAT vs. Custom:VMnet2.
- **SMB port 445 showed filtered despite the firewall being disabled:** the adapter's Windows Firewall network profile had reset to Public after getting a new IP. Fixed with `Set-NetConnectionProfile -NetworkCategory Private` plus re-disabling the firewall on all profiles.
- **Kali had no IP on its NAT adapter and `dhclient` wasn't available:** newer Kali uses `dhcpcd`/`nmcli` instead; `sudo dhcpcd eth0` fixed it.

**Next steps:**
- Extend Detection 8 to catch the `RunAsPPL` value being deleted
- Reduce repeat alerts: searches run every 5 minutes over a 15-minute window, so one event can trigger up to three times
- Build a dashboard with one panel per detection
- Map detections to MITRE ATT&CK in a coverage table
- Possibly add an Active Directory domain controller and detect Kerberoasting
