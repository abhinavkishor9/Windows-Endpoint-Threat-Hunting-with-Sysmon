# Investigation Timeline – Endpoint Threat Hunting with Sysmon

## Investigation Overview

**Lab:** Step03-Lab07 – Endpoint Threat Hunting with Sysmon

**Workspace:** `C:\EPP-EDR-Labs\Step03-Lab07`

**Event channel:** `Microsoft-Windows-Sysmon/Operational`

The investigation was conducted as a sequence of endpoint preparation, telemetry collection, event analysis, controlled validation, cleanup and evidence preservation activities.

The supplied records contain event timestamps from 31 December 2026 and initial Sysmon verification output from 1 January 2027. The exact start and end timestamps of the 24-hour hunting window were not included in the supplied extracts.

## Activity Timeline

| Stage | Activity | Result |
|---|---|---|
| 1 | Created the Lab07 workspace and subdirectories | Evidence, analysis and reports directories prepared |
| 2 | Recorded endpoint information | `system-information.csv` generated |
| 3 | Verified Sysmon service | `Sysmon64` reported Running |
| 4 | Checked Sysmon Operational channel | Recent events successfully returned |
| 5 | Defined a 24-hour hunting window | Selected Event IDs 1, 3, 11, 12, 13, 14 and 22 |
| 6 | Collected Sysmon events | `sysmon-hunting-events.csv` generated |
| 7 | Grouped collected events by Event ID | 2,600 Event ID 1 records reported |
| 8 | Reviewed process creation activity | Process image, command line, user and parent context examined |
| 9 | Enumerated Process GUID values | Process identifiers available for correlation |
| 10 | Reviewed file activity | `file-hunting.csv` was empty |
| 11 | Reviewed Registry activity | `registry-hunting.csv` was empty |
| 12 | Reviewed network and DNS activity | Both category exports were empty |
| 13 | Parsed Sysmon XML event data | `structured-sysmon-events.csv` generated |
| 14 | Started controlled activity | Test start timestamp recorded |
| 15 | Created marker file and Registry test key; launched Notepad | Controlled endpoint activity performed |
| 16 | Queried events around the controlled test | 25 Event ID 1 records reported |
| 17 | Removed controlled artifacts | Registry key and marker file confirmed absent |
| 18 | Generated SHA256 manifest | Evidence hashes exported and reviewed |

## Selected Event Evidence

### Process creation

A sampled Sysmon Event ID 1 record showed `rundll32.exe` executing:

`rundll32.exe AppXDeploymentExtensions.OneCore.dll,ShellRefresh`

The recorded parent process was `svchost.exe`, running with the `AppXSvc` service context.

The event was retained as process investigation evidence. The available record does not establish malicious activity.

### Controlled activity

The controlled test included:

- Marker file creation.
- Registry key and value creation.
- Notepad execution.

The controlled-test export showed 25 Event ID 1 records. The supplied grouping did not show matching file or Registry event IDs.

### Cleanup

The final cleanup verification returned:

| Artifact | Verification |
|---|---|
| Registry test key | Absent |
| Marker file | Absent |

## Evidence Integrity

The SHA256 manifest included the principal evidence exports and excluded the manifest file itself.

The following category exports had the empty-file SHA256:

- `file-hunting.csv`
- `registry-hunting.csv`
- `network-hunting.csv`
- `dns-hunting.csv`

Hash:

`E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`

## Final Assessment

The investigation confirmed that Sysmon process-creation telemetry was available and could be exported and parsed.

The empty file, Registry, network and DNS exports, together with the limited controlled-test event coverage, identified areas requiring further telemetry validation.

The investigation therefore concluded with process-creation visibility demonstrated, but complete coverage across all selected Sysmon event categories not established.
