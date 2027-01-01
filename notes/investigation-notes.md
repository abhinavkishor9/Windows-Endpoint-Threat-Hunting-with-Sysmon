# Investigation Notes – Endpoint Threat Hunting with Sysmon

## 1. Investigation Overview

This investigation examined Windows endpoint telemetry using Sysmon to identify and organize potentially relevant process, file, Registry, network and DNS activity.

The work focused on a 24-hour hunting window, event-level analysis, structured XML parsing, controlled activity validation and evidence integrity.

**Workspace:**

`C:\EPP-EDR-Labs\Step03-Lab07`

**Sysmon channel:**

`Microsoft-Windows-Sysmon/Operational`

## 2. Environment Verification

The investigation workspace was created with separate directories for:

- Evidence
- Analysis
- Reports

System information was exported to:

`system-information.csv`

The Sysmon service check returned:

| Component | Observed status |
|---|---|
| Service | Sysmon64 |
| Status | Running |
| Operational event channel | Accessible |

Recent Sysmon events were successfully retrieved, confirming that the event channel contained records during the initial verification.

## 3. Hunting Collection

A 24-hour time window was defined using the collection end time and a start time 24 hours earlier.

The selected event IDs were:

| Event ID | Investigation focus |
|---|---|
| 1 | Process creation |
| 3 | Network connections |
| 11 | File creation |
| 12 | Registry object creation/deletion |
| 13 | Registry value modification |
| 14 | Registry key/value rename |
| 22 | DNS queries |

The collection was exported to:

`sysmon-hunting-events.csv`

### Collection summary

The reported event grouping showed:

| Event ID | Count |
|---|---:|
| 1 | 2,600 |

No counts for the other selected event IDs were shown in the supplied collection summary.

This means the available summary confirms 2,600 process-creation records. It does not provide a complete numerical breakdown for every event type.

## 4. Process Creation Analysis

Process creation events were separated for review and exported to:

`process-hunting.csv`

A sample event contained the following information:

| Field | Observed value |
|---|---|
| Image | `C:\Windows\System32\rundll32.exe` |
| Command line | `rundll32.exe AppXDeploymentExtensions.OneCore.dll,ShellRefresh` |
| Parent image | `C:\Windows\System32\svchost.exe` |
| Parent command line | `C:\Windows\system32\svchost.exe -k wsappx -p -s AppXSvc` |
| User | `DESKTOP-86UFM51\ASUS` |
| Parent user | `NT AUTHORITY\SYSTEM` |
| Integrity level | Medium |
| Process ID | 10192 |
| Parent process ID | 4988 |

The sample included the following executable SHA256:

`076592CA1957F8F357CC201F0015072C612F5770AD7DE85F87F254253C754DD7`

### Assessment

The process name, command line, executable metadata and parent process context were available for analysis.

The presence of `rundll32.exe` should not be treated as inherently malicious. It is a legitimate Windows executable and must be evaluated using its command line, parent process, user context, execution history and surrounding activity.

The supplied evidence does not establish malicious execution.

## 5. Process GUID Review

Process GUID values were enumerated from the collected events.

Process GUIDs provide a useful correlation reference because process IDs can be reused over time.

For process-based investigations, the following relationships are important:

- `ProcessGuid` identifies the process associated with an event.
- `ProcessId` provides the operating-system process identifier.
- `ParentProcessGuid` identifies the parent process where supplied.
- `ParentImage` identifies the parent executable.
- Timestamps help establish the order of activity.

A process GUID should be interpreted in the context of the event and its associated process metadata.

## 6. File Creation Hunting

Sysmon Event ID 11 records file creation activity.

The file-event subset was exported to:

`file-hunting.csv`

The supplied evidence shows that this export was empty.

Its SHA256 was:

`E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`

This is the hash of an empty file.

### Assessment

No file-creation records were present in the exported category file.

This is not proof that no files were created during the hunting window. Possible explanations include event configuration, collection scope, filtering, or the absence of matching records in the queried data.

The supplied output does not establish which explanation applies.

## 7. Registry Activity Hunting

Registry events were separated using:

- Event ID 12 – Registry object creation/deletion
- Event ID 13 – Registry value modification
- Event ID 14 – Registry key/value rename

The results were exported to:

`registry-hunting.csv`

The supplied export was empty.

Its SHA256 was:

`E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`

### Assessment

The category export did not contain Registry event records.

This does not establish that no Registry activity occurred. It indicates only that the corresponding exported dataset contained no records.

## 8. Network and DNS Hunting

Network and DNS activity were reviewed using:

| Event ID | Activity |
|---|---|
| 3 | Network connection |
| 22 | DNS query |

The results were exported separately:

- `network-hunting.csv`
- `dns-hunting.csv`

Both files were empty.

Both had the SHA256 hash:

`E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`

### Assessment

No records were present in the two category-specific exports.

The result does not establish that the endpoint made no network connections or DNS queries. The available evidence does not identify whether the empty results were caused by Sysmon configuration, collection scope, filtering or the absence of matching records.

## 9. Structured XML Parsing

Sysmon events were parsed from their XML representation.

The parsing process extracted named event-data fields and organized them into a structured CSV file:

`structured-sysmon-events.csv`

The selected fields included:

- TimeCreated
- EventID
- RecordID
- ProcessGuid
- ProcessId
- Image
- CommandLine
- ParentProcessGuid
- ParentImage
- TargetFilename
- TargetObject
- DestinationIp
- DestinationPort
- QueryName
- User

The structured output made it easier to review common fields across different event types.

### Important parsing consideration

Not every Sysmon event contains every field.

For example, a process-creation event may contain process and parent-process information but no destination IP or Registry target. Empty fields in a structured CSV are therefore expected when the original event type does not provide those values.

A blank field must not automatically be interpreted as missing telemetry.

## 10. Controlled Activity Validation

A controlled test was performed to generate known endpoint activity.

### Activities performed

1. Created a marker file:

   `LAB07-test-marker.txt`

2. Created a Registry key:

   `HKCU:\Software\LAB07_ThreatHunting`

3. Added a Registry value:

   `TestStatus=ControlledActivity`

4. Started Notepad using:

   `Start-Process notepad.exe`

The test start time was recorded before the activities were performed.

Sysmon events were queried around the controlled test period and exported to:

`controlled-test-events.csv`

### Controlled-test result

The event grouping showed:

| Event ID | Count |
|---|---:|
| 1 | 25 |

The supplied output showed 25 process-creation records.

It did not show Event IDs 11, 12, 13 or 14 in the controlled-test grouping.

### Assessment

The controlled test demonstrated that process-creation telemetry was available around the test period.

However, the available output does not confirm that the marker-file creation or Registry operations were captured by the expected Sysmon event types.

This is a telemetry-validation limitation that should be investigated separately.

## 11. Cleanup Verification

The controlled Registry key and marker file were removed.

The cleanup verification returned:

| Check | Result |
|---|---|
| Registry key exists | False |
| Marker file exists | False |

The controlled artifacts were therefore confirmed absent at the time of verification.

The exported evidence was retained separately.

## 12. Evidence Integrity

A SHA256 manifest was generated for the evidence files.

The manifest was excluded from its own input to avoid attempting to hash the file while it was being written.

Output:

`sha256-manifest.csv`

### Selected evidence hashes

| File | SHA256 |
|---|---|
| `controlled-test-events.csv` | `055404D569042E5B8B1ED4CF42506A193E31B0F2309C31F486B3434C21434D5E` |
| `dns-hunting.csv` | `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855` |
| `file-hunting.csv` | `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855` |
| `network-hunting.csv` | `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855` |
| `process-hunting.csv` | `F2743295E5F94362FB370EA098DDBDAB658088E87B16A38E874C8EB95E3AF8B5` |
| `registry-hunting.csv` | `E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855` |
| `structured-sysmon-events.csv` | `1D861FE0D2D117F764094A27BBBEA1207684F387E9CC850338DEBF1E502E256E` |
| `sysmon-hunting-events.csv` | `5C4E4F2E30587286C84DC22BFAC1310206E4934DAAEEEEDC9F0DFD393A494D3F` |
| `system-information.csv` | `E4389D0FA2057043FA6CC3AC59F7D07F9E7A917449D35362B8B43A4A1E58580A` |

## 13. Findings and Assessment

### Confirmed observations

- Sysmon64 was running.
- The Sysmon Operational channel was accessible.
- The reported 24-hour collection contained 2,600 Event ID 1 records.
- Process metadata and parent-process context were available in sampled process events.
- Structured XML parsing produced a CSV export.
- Controlled activity produced 25 Event ID 1 records in the controlled-test export.
- The controlled Registry key and marker file were absent after cleanup.
- A SHA256 manifest was generated for the evidence files.

### Investigation limitations

- File, Registry, network and DNS category exports were empty.
- The controlled-test event grouping showed only Event ID 1.
- The supplied event summary did not provide counts for all selected event IDs.
- The evidence does not establish why the category exports were empty.
- The sampled process event does not establish malicious activity.

### Overall conclusion

The investigation demonstrated process-focused Sysmon threat hunting, structured event parsing and evidence integrity practices.

It also identified a key limitation: the available output did not demonstrate equivalent visibility across all selected event categories.

The appropriate conclusion is that process-creation telemetry was available and useful for investigation, while file, Registry, network and DNS visibility requires further validation before the endpoint can be considered fully covered by this hunting workflow.
