# Windows Endpoint Threat Hunting with Sysmon
## Overview

This lab focuses on structured threat hunting across Windows endpoint telemetry using Sysmon.

Previous investigations examined individual endpoint areas such as persistence, services, PowerShell, Registry activity, network connections and scheduled tasks. This lab brings those investigation skills together by examining multiple Sysmon event types within a defined hunting window and organizing the collected telemetry for further analysis.

The objective is to identify potentially unusual endpoint behaviour, understand relationships between events, validate monitoring visibility through controlled activity, and preserve the collected evidence.

## Lab Environment

- Operating System: Windows
- Endpoint monitoring: Sysmon
- Shell: PowerShell
- Sysmon channel: `Microsoft-Windows-Sysmon/Operational`
- Workspace: `C:\EPP-EDR-Labs\Step03-Lab07`

The Sysmon service was confirmed as running, and the operational event channel was accessible during the investigation.

## Hunting Scope

The investigation collected the following Sysmon event types:

| Event ID | Activity |
|---|---|
| 1 | Process creation |
| 3 | Network connection |
| 11 | File creation |
| 12 | Registry object create/delete |
| 13 | Registry value set |
| 14 | Registry key/value rename |
| 22 | DNS query |

The collected events were exported for individual review and structured analysis.

## Investigation Activities

1. Prepared the investigation workspace and recorded endpoint information.
2. Verified the Sysmon service and inspected recent operational events.
3. Collected selected Sysmon events from a 24-hour hunting window.
4. Reviewed process creation activity and examined process metadata.
5. Investigated file, Registry, network and DNS event categories.
6. Parsed Sysmon XML event data into structured CSV output.
7. Performed controlled file, Registry and process activity.
8. Queried Sysmon events around the controlled activity.
9. Removed the controlled test artifacts and verified cleanup.
10. Generated a SHA256 evidence manifest.

## Key Findings

### Process creation activity

The 24-hour collection returned 2,600 Sysmon Event ID 1 records.

A sample process event showed:

- Image: `C:\Windows\System32\rundll32.exe`
- Command line: `rundll32.exe AppXDeploymentExtensions.OneCore.dll,ShellRefresh`
- Parent image: `C:\Windows\System32\svchost.exe`
- Parent service context: `AppXSvc`
- Integrity level: Medium
- Executable SHA256:

  `076592CA1957F8F357CC201F0015072C612F5770AD7DE85F87F254253C754DD7`

The sampled command and parent context provide investigation context. The event alone does not establish malicious activity.

### File, Registry, network and DNS exports

The following category exports were empty:

- `file-hunting.csv`
- `registry-hunting.csv`
- `network-hunting.csv`
- `dns-hunting.csv`

Each had the SHA256 hash:

`E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`

This is the SHA256 hash of an empty file. It confirms that these exports contained no records; it does not prove that the endpoint had no file, Registry, network or DNS activity.

### Controlled activity

The controlled test created:

- A marker file: `LAB07-test-marker.txt`
- A Registry key: `HKCU:\Software\LAB07_ThreatHunting`
- A Registry value: `TestStatus=ControlledActivity`
- A Notepad process

The controlled-test event export contained 25 Event ID 1 records. No Event IDs 11, 12, 13 or 14 were present in the reported grouped output.

The test artifacts were subsequently removed. Both the Registry key and marker file were confirmed absent during cleanup verification.

## Evidence and Integrity

The investigation generated CSV evidence exports and a SHA256 manifest.

The manifest was generated while excluding `sha256-manifest.csv` itself to avoid attempting to hash the file while it was being written.

Evidence hashes provide an integrity reference for the collected files. They do not independently establish the accuracy or completeness of the underlying telemetry.

## Investigation Limitations

- The category-specific file, Registry, network and DNS exports were empty.
- The controlled-test export showed process-creation events but did not demonstrate capture of all expected event categories.
- A sample process event is not sufficient to determine whether a process is malicious.
- Event correlation requires consideration of process identifiers, timestamps, parent-child relationships and event-specific fields.
- Empty results must be treated as collection outcomes, not proof of absence.

## Conclusion

This investigation demonstrated how Sysmon can support endpoint threat hunting through event collection, process analysis, structured XML parsing and evidence preservation.

The strongest confirmed result was the availability of process-creation telemetry, including 2,600 Event ID 1 records in the selected hunting window. The empty category exports and limited controlled-test event coverage also highlighted why a threat hunter must validate telemetry before drawing conclusions from missing events.

The lab reinforces an important investigation principle:

**A useful threat-hunting result is not simply an event that looks suspicious. It is an evidence-backed conclusion that accounts for context, correlation and collection limitations.**
