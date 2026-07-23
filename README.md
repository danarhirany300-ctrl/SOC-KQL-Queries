# 🔎 SOC KQL Queries

A collection of Microsoft Defender XDR and Microsoft Sentinel Kusto Query Language (KQL) queries used during my SOC Analyst training.

These queries are designed for threat hunting, incident investigation, and security monitoring.

---

# 📚 Categories

- Process Investigation
- Network Investigation
- Authentication Investigation
- File Investigation
- Registry Investigation
- Email Investigation
- USB Investigation
- PowerShell Detection
- Ransomware Detection
- Credential Theft
- Persistence Detection
- Lateral Movement
- Data Exfiltration
- Web Shell Detection

---

# 1. Suspicious PowerShell

```kusto
DeviceProcessEvents
| where FileName == "powershell.exe"
| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine
| order by TimeGenerated desc
```

Purpose:

Detect PowerShell execution across endpoints.

---

# 2. Encoded PowerShell

```kusto
DeviceProcessEvents
| where ProcessCommandLine contains "-EncodedCommand"
| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine
```

Purpose:

Identify obfuscated PowerShell commands.

---

# 3. ProcDump Execution

```kusto
DeviceProcessEvents
| where FileName == "procdump.exe"
| project TimeGenerated, DeviceName, ProcessCommandLine
```

Purpose:

Detect potential LSASS credential dumping.

---

# 4. Mimikatz Detection

```kusto
DeviceProcessEvents
| where FileName contains "mimikatz"
| project TimeGenerated, DeviceName, AccountName
```

Purpose:

Identify credential dumping tools.

---

# 5. LSASS Access

```kusto
DeviceProcessEvents
| where ProcessCommandLine contains "lsass"
| project TimeGenerated, DeviceName, ProcessCommandLine
```

Purpose:

Investigate possible credential theft.

---

# 6. PsExec Detection

```kusto
DeviceProcessEvents
| where FileName == "psexecsvc.exe"
| project TimeGenerated, DeviceName, AccountName
```

Purpose:

Detect remote execution using PsExec.

---

# 7. Remote Logons

```kusto
DeviceLogonEvents
| where LogonType == "RemoteInteractive"
| project TimeGenerated, DeviceName, AccountName
```

Purpose:

Review Remote Desktop logins.

---

# 8. Failed Logins

```kusto
DeviceLogonEvents
| where ActionType == "LogonFailed"
| summarize Attempts=count() by AccountName, RemoteIP
| order by Attempts desc
```

Purpose:

Identify brute-force attacks.

---

# 9. Large Outbound Transfers

```kusto
DeviceNetworkEvents
| where SentBytes > 1000000000
| project TimeGenerated, DeviceName, RemoteIP, SentBytes
```

Purpose:

Detect potential data exfiltration.

---

# 10. External Connections

```kusto
DeviceNetworkEvents
| where RemoteIPType == "Public"
| project TimeGenerated, DeviceName, InitiatingProcessFileName, RemoteIP
```

Purpose:

Review outbound internet communication.

---

# 11. New Executables Created

```kusto
DeviceFileEvents
| where ActionType == "FileCreated"
| where FileName endswith ".exe"
| project TimeGenerated, DeviceName, FileName, FolderPath
```

Purpose:

Detect newly dropped executables.

---

# 12. ZIP Archives Created

```kusto
DeviceFileEvents
| where FileName endswith ".zip"
| project TimeGenerated, DeviceName, FileName
```

Purpose:

Identify archive creation before exfiltration.

---

# 13. Registry Run Keys

```kusto
DeviceRegistryEvents
| where RegistryKey contains "CurrentVersion\\Run"
| project TimeGenerated, DeviceName, RegistryValueName, RegistryValueData
```

Purpose:

Detect persistence through Run keys.

---

# 14. Scheduled Tasks

```kusto
DeviceProcessEvents
| where ProcessCommandLine contains "schtasks"
| project TimeGenerated, DeviceName, ProcessCommandLine
```

Purpose:

Identify scheduled task persistence.

---

# 15. USB Devices

```kusto
DeviceEvents
| where ActionType == "UsbDriveMounted"
| project TimeGenerated, DeviceName, AccountName
```

Purpose:

Monitor USB device connections.

---

# 16. Web Shell Activity

```kusto
DeviceProcessEvents
| where InitiatingProcessFileName == "w3wp.exe"
| project TimeGenerated, FileName, ProcessCommandLine
```

Purpose:

Detect command execution through IIS.

---

# 17. Command Prompt Spawned by IIS

```kusto
DeviceProcessEvents
| where InitiatingProcessFileName == "w3wp.exe"
| where FileName == "cmd.exe"
```

Purpose:

Identify possible web shell execution.

---

# 18. Suspicious Services

```kusto
DeviceProcessEvents
| where InitiatingProcessFileName == "services.exe"
| project TimeGenerated, FileName, ProcessCommandLine
```

Purpose:

Review processes started by Windows Services.

---

# 19. Active Directory Enumeration

```kusto
DeviceProcessEvents
| where ProcessCommandLine contains "Get-ADUser"
or ProcessCommandLine contains "Get-ADComputer"
```

Purpose:

Detect Active Directory reconnaissance.

---

# 20. Outlook Launching Word

```kusto
DeviceProcessEvents
| where InitiatingProcessFileName == "OUTLOOK.EXE"
| where FileName == "WINWORD.EXE"
```

Purpose:

Identify possible phishing document execution.

---

# 21. Office Launching PowerShell

```kusto
DeviceProcessEvents
| where InitiatingProcessFileName in ("WINWORD.EXE","EXCEL.EXE","OUTLOOK.EXE")
| where FileName == "powershell.exe"
```

Purpose:

Detect macro-based attacks.

---

# 22. Ransomware Indicators

```kusto
DeviceFileEvents
| where FileName endswith ".locked"
```

Purpose:

Identify encrypted files.

---

# 23. Ransom Note Detection

```kusto
DeviceFileEvents
| where FileName contains "README"
```

Purpose:

Detect ransom note creation.

---

# 24. Email Attachments

```kusto
EmailAttachmentInfo
| project TimeGenerated, FileName, SHA256
```

Purpose:

Review email attachments.

---

# 25. Inbox Rules

```kusto
CloudAppEvents
| where ActionType == "New-InboxRule"
```

Purpose:

Detect Business Email Compromise persistence.

---

# 26. Successful Cloud Logins

```kusto
SigninLogs
| where ResultType == 0
| project TimeGenerated, UserPrincipalName, IPAddress, Location
```

Purpose:

Review successful Microsoft Entra ID sign-ins.

---

# 27. Public IP Logins

```kusto
SigninLogs
| where IPAddress !startswith "10."
| project TimeGenerated, UserPrincipalName, IPAddress, Location
```

Purpose:

Identify cloud logins from external IP addresses.

---

# 28. Archive Creation

```kusto
DeviceProcessEvents
| where FileName == "7z.exe"
```

Purpose:

Detect file compression before exfiltration.

---

# 29. WhoAmI Execution

```kusto
DeviceProcessEvents
| where ProcessCommandLine contains "whoami"
```

Purpose:

Detect attacker reconnaissance.

---

# 30. IPConfig Execution

```kusto
DeviceProcessEvents
| where ProcessCommandLine contains "ipconfig"
```

Purpose:

Identify network reconnaissance.

---

# 📈 Skills Demonstrated

- Microsoft Defender XDR Hunting
- Microsoft Sentinel Hunting
- Threat Hunting
- IOC Identification
- Incident Investigation
- Process Analysis
- Network Analysis
- Registry Analysis
- File Analysis
- Authentication Investigation
- Cloud Investigation
- MITRE ATT&CK Mapping

---

# 🎯 Goal

This repository documents the KQL queries I developed and practiced while training for a Junior SOC Analyst role. The queries focus on detecting common attacker techniques, supporting incident investigations, and improving threat hunting skills in Microsoft Defender XDR and Microsoft Sentinel.
