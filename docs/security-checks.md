# Additional Windows detections

These files extend the four original rules. The manager and agent snippets reproduce the configuration used in the lab. The clipboard demo is a reusable version of the interactive test. The SCA template omits the local Windows username.

## Evidence from 30 December 2026

| Check | Observed result | Interpretation |
|---|---|---|
| 110105 · Task Scheduler | One level 6 dashboard alert at 02:14:40 | A disabled task was registered and then removed. Registration alone does not establish persistence or identify the tool used. |
| 110106 · Defender | 17 historical Event 5007 messages matched the exclusion pattern in Windows PowerShell | Live Wazuh delivery remains unverified. This count includes changes in either direction and may include repeated events. The rule cannot attribute a change to a particular command. |
| 110107 · Clipboard | Two level 5 alerts at 02:04:42 and 02:07:16 | A manual test and a timed watcher test each produced an alert. The watcher reads a sequence number only. A change can include clearing the clipboard. |
| 110201 · SCA | Passed | One documented [Snake Keylogger variant path](https://www.fortinet.com/blog/threat-research/deep-dive-into-a-fresh-variant-of-snake-keylogger-malware) was absent. This does not rule out malware. |
| 110202 · SCA | Failed as expected | The harmless empty marker suspicious_test.exe was present. One of two checks passed, giving a 50% policy score. |

For the earlier curl demo, Sysmon Events 1 and 3 shared the same ProcessGuid and PID. That manual comparison linked process creation to an outbound connection. It did not establish an upload.

## Reproduce in a lab

Skip setup steps already completed. Preserve existing configuration files and keep backups outside Git.

1. On the Windows endpoint, enable Task Scheduler Operational logging and confirm Defender Operational logging is enabled. Merge only the two localfile entries from [security-channels.xml](../windows/security-channels.xml) into the agent's existing ossec_config once. Keep the Application event channel enabled for the clipboard demo.
2. For an SCA check, copy [the template](../windows/dlp_keylogger_check.yml.template) outside the repository. Replace both PROFILE_NAME placeholders with the test profile folder name. Save as dlp_keylogger_check.yml in the agent's ruleset/sca folder. Preserve the existing CIS policy. Restart the agent and check Configuration Assessment for the test endpoint.
3. On the manager, check for duplicate IDs before placing [security rules](../manager/dlp_security_rules.xml) and [clipboard rules](../manager/dlp_clipboard_rules.xml) under /var/ossec/etc/rules/. Validate with `sudo /var/ossec/bin/wazuh-analysisd -t` before restarting the manager.
4. Register the event source once in elevated Windows PowerShell 5.1 if it is missing.

```powershell
if (-not [System.Diagnostics.EventLog]::SourceExists('DLP-Clipboard')) {
    New-EventLog -LogName Application -Source 'DLP-Clipboard'
}
```

Run the reviewed [clipboard demo](../windows/ClipboardDemo.ps1) from the project root in a lab session that permits local scripts.

```powershell
.\windows\ClipboardDemo.ps1 -Seconds 60
```

Copy dummy text in Notepad. The watcher stops automatically, never reads clipboard content, and may combine rapid changes in one polling interval. In Threat Hunting, select the time window covering the demo and search for `rule.id:110107`.

## Offline verification

```powershell
python .\demo\test_security_rules.py
```

These tests evaluate selected patterns with Python and assumed Wazuh parent IDs. To check live Defender delivery, look for rule 110106 when a legitimate exclusion change occurs. Leave protection settings unchanged during the demo.
