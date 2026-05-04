# Sysmon Detection Findings

## Summary

- Events reviewed: `5`
- Findings generated: `3`

## Findings

### SYM-100 - Suspicious PowerShell Execution

- Time: `2026-05-03 15:00:10.123`
- Host: `ryozen`
- User: `RYOZEN\sterling`
- Severity: `medium`
- ATT&CK: `T1059.001`
- Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- Parent Image: `C:\Windows\explorer.exe`
- Command Line: `powershell.exe -ExecutionPolicy Bypass -NoProfile -Command Get-ChildItem C:\Windows\Temp | Out-Null`

Analyst note: This event matched deterministic training logic and should be reviewed alongside host context, process ancestry, and expected administrative activity before escalation.

### SYM-110 - Encoded PowerShell Command

- Time: `2026-05-03 15:01:44.512`
- Host: `ryozen`
- User: `RYOZEN\sterling`
- Severity: `high`
- ATT&CK: `T1027, T1059.001`
- Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- Parent Image: `C:\Windows\explorer.exe`
- Command Line: `powershell.exe -EncodedCommand RwBlAHQALQBQAHIAbwBjAGUAcwBzACAAfAAgAE8AdQB0AC0ATgB1AGwAbAA=`

Analyst note: This event matched deterministic training logic and should be reviewed alongside host context, process ancestry, and expected administrative activity before escalation.

### SYM-120 - Unusual rundll32 Parent-Child Behavior

- Time: `2026-05-03 15:03:20.004`
- Host: `ryozen`
- User: `RYOZEN\sterling`
- Severity: `medium`
- ATT&CK: `T1218.011`
- Image: `C:\Windows\System32\rundll32.exe`
- Parent Image: `C:\Windows\System32\cmd.exe`
- Command Line: `rundll32.exe javascript:"\..\mshtml,RunHTMLApplication"`

Analyst note: This event matched deterministic training logic and should be reviewed alongside host context, process ancestry, and expected administrative activity before escalation.
