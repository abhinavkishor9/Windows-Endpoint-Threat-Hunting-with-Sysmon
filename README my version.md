# Windows-Endpoint-Threat-Hunting-with-Sysmon
## Overview
### 1. What Is Endpoint Threat Hunting?

Endpoint threat hunting is a structured investigation process used to search endpoint telemetry for activity that may indicate suspicious behaviour, compromise or misuse.

Unlike alert-driven investigation, threat hunting does not depend entirely on an existing security alert. An analyst develops a hypothesis, examines available evidence, identifies relevant patterns and determines whether the observed activity requires further investigation.

The goal is not to label every unusual event as malicious. It is to establish what happened, understand the context and identify evidence that supports or weakens a hypothesis.

### 2. Role of Sysmon in Threat Hunting

Sysmon is a Windows system service and device driver that records detailed system activity in the Windows Event Log.

Its telemetry can help an analyst investigate:

- Process execution.
- Parent-child process relationships.
- Network connections.
- File creation.
- Registry modifications.
- DNS queries.

Sysmon provides visibility into endpoint behaviour, but it is not a complete security solution by itself. Its usefulness depends on configuration, event collection, retention and the quality of investigation.

### 3. Important Sysmon Event Types

| Event ID | Description | Hunting relevance |
|---|---|---|
| 1 | Process creation | Investigate executable paths, command lines, users and parent processes |
| 3 | Network connection | Review process-associated network connections |
| 11 | File creation | Identify files created by processes |
| 12 | Registry object create/delete | Examine Registry object changes |
| 13 | Registry value set | Investigate Registry value modifications |
| 14 | Registry key/value rename | Review Registry rename activity |
| 22 | DNS query | Examine DNS requests made by processes |

These event types can provide useful evidence when analyzed individually and in combination.

### 4. Process and Parent-Child Correlation

Process creation events contain information about the executable, command line, user and parent process.

Two important identifiers are:

- `ProcessGuid`
- `ParentProcessGuid`

A process GUID helps distinguish a particular process instance from another process that may reuse the same numerical Process ID.

Parent-child relationships help reconstruct execution context. For example, an analyst can investigate which process launched another process and whether the relationship is expected.

A process name alone is insufficient to establish malicious behaviour. The analyst should examine the executable path, command line, parent process, user, integrity level, hash and surrounding events.

### 5. Cross-Event Correlation

Threat hunting becomes more useful when events are examined together.

For example:

1. A process is created.
2. The process creates a file.
3. The process modifies a Registry value.
4. The process makes a network connection.
5. The process performs a DNS query.

When the relevant fields and timestamps support the relationship, these events can help build a more complete activity sequence.

Not every event will contain the same fields. Correlation should use the identifiers and metadata available for each event type rather than assuming that all events share one ProcessGuid.

### 6. Structured XML Parsing

Sysmon events contain structured event data.

Parsing the XML representation allows the analyst to extract named fields and organize them into a consistent CSV format.

This makes it easier to:

- Filter events by process.
- Review parent-child relationships.
- Compare timestamps.
- Identify destination addresses.
- Examine file and Registry targets.
- Build investigation timelines.

Fields that do not apply to a particular event type may remain empty. That is different from an event being absent.

### 7. Controlled Activity and Telemetry Validation

A controlled test creates known endpoint activity so the analyst can check whether the expected telemetry is collected.

Examples include:

- Creating a marker file.
- Creating a temporary Registry key and value.
- Launching a known process.

The analyst then queries the relevant Sysmon event IDs around the test period.

Each activity should be validated independently. For example, observing a process-creation event does not prove that file-creation or Registry events were also captured.

Controlled artifacts should be removed after testing, and cleanup should be verified.

### 8. Evidence Integrity

A SHA256 hash provides a reference value for checking whether an evidence file has changed.

A manifest can record the file path, hashing algorithm and resulting hash.

The manifest should not be included in its own hash input because it is being written during the operation.

Hash validation supports evidence integrity, but it does not prove that the original telemetry was complete, accurate or correctly interpreted.

### 9. Threat-Hunting Reasoning

A disciplined analyst separates findings into different categories:

- **Confirmed observation:** Directly supported by collected evidence.
- **Investigation lead:** An event or pattern that deserves additional examination.
- **Plausible explanation:** A possible interpretation that has not yet been verified.
- **Unknown:** A question that the available evidence cannot answer.
- **Telemetry limitation:** A gap in collection, configuration, retention or validation.

An empty event export should not automatically be interpreted as proof that the underlying activity did not occur.

### 10. Key Takeaway

Sysmon threat hunting is not simply a search for suspicious executable names or isolated events.

It is a structured process of collecting endpoint telemetry, examining event context, correlating related activity, validating monitoring coverage and preserving evidence.

The quality of the final conclusion depends as much on recognizing evidence limitations as it does on identifying potentially suspicious behaviour.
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

## Lab Objectives 
### Primary Objective

Develop a structured approach to Windows endpoint threat hunting by collecting and examining Sysmon telemetry, identifying potentially relevant activity, correlating events and validating the visibility of endpoint monitoring.

### Technical Objectives

By completing this lab, the analyst should be able to:

1. Verify the Sysmon service and confirm access to its Operational event channel.
2. Define a time-bounded hunting window for endpoint investigation.
3. Collect selected Sysmon event types relevant to process, file, Registry, network and DNS activity.
4. Examine process creation records, including executable paths, command lines, users and parent-process information.
5. Understand how ProcessGuid and ParentProcessGuid support process correlation.
6. Separate process, file, Registry, network and DNS events for focused review.
7. Parse Sysmon XML event data and export selected fields into structured CSV evidence.
8. Correlate endpoint events using timestamps, process identifiers and available event metadata.
9. Perform controlled endpoint activity to test expected telemetry visibility.
10. Verify the removal of controlled test artifacts.
11. Generate and review SHA256 hashes for collected evidence.
12. Identify gaps between expected and observed telemetry.

### Investigation Objectives

The investigation should also establish the ability to:

- Distinguish an unusual event from a confirmed security incident.
- Examine process execution in its parent-process and user context.
- Recognize when an event category has no records in the exported dataset.
- Avoid interpreting empty exports as proof that no underlying activity occurred.
- Separate confirmed observations from assumptions and unresolved questions.
- Document evidence and limitations clearly enough for another analyst to review.

### Expected Learning Outcomes

At the end of the lab, the analyst should understand how to:

- Conduct a basic multi-event Sysmon threat hunt.
- Use structured endpoint telemetry to support an investigation.
- Apply process-based and time-based event correlation.
- Validate monitoring through controlled activity.
- Preserve evidence and document its integrity.
- Make defensible conclusions without overstating what the available telemetry proves.

## Lab Scenario 
### Scenario

A Windows endpoint is being reviewed as part of a routine security monitoring and threat-hunting exercise.

The security analyst has access to Sysmon telemetry but does not have a confirmed security alert or a specific incident to investigate. The task is to examine recent endpoint activity and determine whether the available records reveal behaviour that warrants further investigation.

Rather than focusing on a single event or executable, the analyst must review multiple categories of endpoint activity and identify relationships between events.

### Investigation Context

The analyst is required to examine a 24-hour period of Sysmon telemetry.

The hunting scope includes:

- Process creation and parent-child relationships.
- File creation activity.
- Registry object and value modifications.
- Network connections.
- DNS queries.

The analyst must determine what information is available, identify potentially relevant activity and document any limitations in the collected telemetry.

### Investigation Tasks

The analyst begins by verifying that Sysmon is running and that its Operational event channel is accessible.

Selected event records are then collected and exported for review. Process activity is examined using executable paths, command lines, user information, parent processes and process identifiers.

The analyst also separates file, Registry, network and DNS events into individual datasets. These records are reviewed alongside structured XML output to support filtering and correlation.

Where event categories return no records, the analyst must avoid assuming that the corresponding activity did not occur. The collection scope and monitoring configuration must be considered before drawing conclusions.

### Controlled Validation

To test monitoring visibility, the analyst performs a small set of known activities on the endpoint:

1. Creates a marker file.
2. Creates a temporary Registry key and value.
3. Launches Notepad.

Sysmon records are queried around the controlled activity period to determine which events were captured.

The analyst then removes the test artifacts and verifies that the marker file and Registry key no longer exist.

### Evidence Requirements

The investigation must retain the relevant event exports, structured event data, system information and a SHA256 evidence manifest.

The analyst should record:

- What was observed.
- Which event records support the observation.
- What could not be established.
- Whether controlled activity generated the expected telemetry.
- Whether the evidence files were successfully hashed.

### Expected Investigation Outcome

The final report should provide an evidence-based assessment of endpoint visibility and potentially relevant activity.

It should distinguish confirmed observations from investigation leads and unresolved questions. It should also identify any telemetry gaps that prevent a stronger conclusion.

The purpose is not to manufacture a security incident from ordinary endpoint activity. It is to demonstrate how a SOC analyst can conduct a disciplined threat hunt, validate available telemetry and communicate findings without making unsupported claims.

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

