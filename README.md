# Endpoint DLP monitoring lab

**Ritesh Bhowmick · Windows 11 · Sysmon · Wazuh 4.14 · PowerShell**

What can an analyst see when a Windows user copies a payroll file into an export folder? This lab uses a dummy CSV to trace the file's lifecycle and tests four custom Wazuh rules in a single PowerShell run.

## Results from the live demo

The Wazuh dashboard showed four alerts from one Windows agent on 29 December 2026. Times below are local to the dashboard. The descriptions are shortened to omit personal identifiers.

| Time | Rule | Level | Sysmon event | What triggered it |
|---|---|---:|---|---|
| 19:35:07 | 110101 | 8 | 11 · FileCreate | A CSV appeared under `C:\VirtualUSB\DLP-Export` |
| 19:35:13 | 110104 | 8 | 11 · FileCreate | An empty file with an .exe extension appeared in the lab profile folder |
| 19:35:13 | 110102 | 5 | 1 · ProcessCreate | Windows launched curl.exe |
| 19:35:14 | 110103 | 7 | 3 · NetworkConnect | curl.exe initiated an outbound connection |

**Interpretation.** Rule 110101 checks the destination path and file extension. A harmless CSV can trigger it. The simulated drive is a local folder alias. The network test downloads a public web page and discards the response. It never sends the CSV. These alerts support investigation without proving a physical USB transfer, data theft or malware execution. The lab does not inspect file contents or block transfers.

## How events reach the dashboard

```mermaid
flowchart TD
    Demo[PowerShell demo] --> File[Changes in Confidential]
    Demo --> Events[File writes and curl activity]
    File --> FIM[Wazuh file integrity monitoring]
    Events --> Sysmon[Sysmon event log]
    FIM --> Agent[Windows Wazuh agent]
    Sysmon --> Agent
    Agent --> Manager[Wazuh manager on Ubuntu]
    Manager --> Filebeat --> Indexer[Wazuh indexer] --> Dashboard[Wazuh dashboard]
```

File integrity monitoring tracks creation, modification and deletion in the source folder. Sysmon records selected activity at the destination and the curl process and connection. The manager evaluates the custom rules. The dashboard query below selects only the four custom rules.

## Reproduce the experiment

Use an authorized lab with a working Wazuh manager, indexer and dashboard, a connected Windows agent and Sysmon. The demonstration used an Ubuntu Server 24.04 virtual machine and Windows PowerShell 5.1. Run the Windows commands from the project root.

### 1. Configure the endpoint and manager

- Create `C:\DLP-Lab\Confidential` on Windows. Apply [sysmon.xml](windows/sysmon.xml) to your lab Sysmon installation after reviewing the existing filters.
- Merge the two [agent configuration snippets](windows/agent-snippets.txt) into the indicated sections of the Windows agent configuration once. Restart the agent and verify it is connected.
- Install [dlp_rules.xml](manager/dlp_rules.xml) in `/var/ossec/etc/rules/` on the Ubuntu manager. Check that the rule IDs are unique. Validate with `sudo /var/ossec/bin/wazuh-analysisd -t` and restart the manager after validation succeeds.

### 2. Check the rules offline

Run with Python 3 from the project root.

```powershell
python .\demo\test_rules.py
```

All **10 checks passed** in the lab. The [test script](demo/test_rules.py) parses both XML files and tests sample fields against compatible regular expressions using Python. It assumes parent rule IDs. The live demo separately verifies Windows collection, decoding, rule matching and delivery.

### 3. Run the demo

In a normal Windows PowerShell window, use an unused drive letter. If Z is already mapped to the lab folder, skip the first two commands. If it belongs to another drive, pick a free letter and adjust both commands that use Z.

```powershell
New-Item -ItemType Directory -Force C:\VirtualUSB
subst Z: C:\VirtualUSB
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\windows\Demo.ps1 -Drive Z -Network -Marker
```

Review [Demo.ps1](windows/Demo.ps1) before running it. If Windows marks the downloaded script as blocked, verify its source and contents before using `Unblock-File -LiteralPath .\windows\Demo.ps1` for that file.

The script creates and edits a unique synthetic CSV, copies it to the export folder and deletes the original generated CSV. The export copy and empty marker remain for inspection. Omit `-Network` to skip the example.com request or `-Marker` to skip the empty file. The marker is never executed.

### 4. Verify the evidence

Open **Threat Hunting → Events**, select the time window containing the run and search for `rule.groups:dlp_lab`. Check the rule IDs and timestamps. Compare the process GUIDs on the curl events to confirm whether they belong to the same process. Open **File Integrity Monitoring → Events** separately for the original CSV.

Two details mattered during testing.

- **Drive alias.** Sysmon recorded the underlying path for Z. Rule 110101 accepts both the drive-root DLP-Export directory and the VirtualUSB variant. It covers CSV, XLSX, PDF and ZIP extensions.
- **Network visibility.** A short header request did not consistently produce Event 3 in this lab. The demo uses a rate-limited GET. If the connection alert is missing, check the local Sysmon Operational log for Event 3 before changing the manager rules.

After testing, use `subst Z: /D` only if you created that mapping for the lab. This removes the alias and leaves the files in place. Keep raw logs, credentials, keys and installation archives out of the repository.

## Live Detection Dashboard

![Wazuh Detection Results](screenshots/01-all-detections.png)


## Additional Security Features

| Feature | Rule ID | Status |
|---|---|---|
| Scheduled Task Detection | 110105 | Live verified |
| Windows Defender Exclusion Monitoring | 110106 | Historical pattern verified |
| Clipboard Activity Monitoring | 110107 | Live verified |
| Known Keylogger File Indicator | 110201 | SCA verified |
| Simulated Suspicious File Detection | 110202 | SCA verified |

### Additional Capabilities

- Metadata-only clipboard activity monitoring
- Scheduled task registration detection
- Windows Defender exclusion change monitoring
- Custom Security Configuration Assessment policies
- Process and network event correlation through ProcessGuid
- Automated security rule testing

[Detailed security assessment and testing documentation](docs/security-checks.md)

