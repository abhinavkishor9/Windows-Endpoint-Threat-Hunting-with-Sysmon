# Troubleshooting Notes – Endpoint Threat Hunting with Sysmon

## 1. Sysmon Service and Event Channel Verification

### Observation

The investigation depended on the Sysmon Operational event channel.

### Verification commands

```powershell
Get-Service Sysmon64

Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 10 |
Select-Object TimeCreated, Id, RecordId |
Format-Table -AutoSize
```

### Result

The Sysmon64 service was running, and recent events were returned from the Operational channel.

### Lesson

A running Sysmon service and accessible event channel establish that the service is operating and records are available. They do not, by themselves, establish that every required event category is configured for collection.

---

## 2. Empty Event Category Exports

### Observation

The following exports were empty:

- `file-hunting.csv`
- `registry-hunting.csv`
- `network-hunting.csv`
- `dns-hunting.csv`

All four had the SHA256 hash:

`E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`

### Interpretation

This is the standard SHA256 hash of an empty file.

The hash confirms the contents of the exported files, not the absence of activity on the endpoint.

### Recommended checks

Review the event collection before interpreting empty results:

```powershell
$SysmonLog = "Microsoft-Windows-Sysmon/Operational"

Get-WinEvent -LogName $SysmonLog -MaxEvents 5000 |
Group-Object Id |
Select-Object Name, Count |
Sort-Object Name
```

Check the Sysmon configuration and confirm whether the relevant event types are included.

Also verify:

- The hunting time window.
- The event IDs used in the query.
- Whether the event channel retained records for the selected period.
- Whether the export pipeline received any matching events.

### Lesson

An empty CSV is a collection result, not proof that the underlying activity did not happen.

---

## 3. Controlled Test Did Not Show Expected File and Registry Events

### Observation

The controlled test created a marker file, created a Registry key and value, and launched Notepad.

The controlled-test export contained 25 Event ID 1 records only.

### Interpretation

The process-creation activity was visible in the exported results.

The supplied output did not demonstrate corresponding Event IDs 11, 12 or 13 for the file and Registry operations.

### Recommended checks

1. Review the active Sysmon configuration.
2. Confirm whether file creation and Registry events are enabled.
3. Check whether configured include/exclude rules affect the tested paths.
4. Query the event channel directly around the recorded test timestamps.
5. Compare the original event records with the exported CSV.

### Lesson

A controlled test should validate each expected event category independently. Capturing a process event does not prove that file and Registry telemetry are working.

---

## 4. Structured XML Parsing

### Observation

Sysmon events were parsed using the XML representation returned by `ToXml()`.

### Parsing approach

```powershell
[xml]$Xml = $Event.ToXml()

$Data = @{}

foreach ($Node in $Xml.Event.EventData.Data) {
    if ($Node.Name) {
        $Data[$Node.Name] = $Node.InnerText
    }
}
```

### Important consideration

Different Sysmon event types expose different event-data fields.

A process event may not contain fields such as `DestinationIp`, `TargetFilename` or `QueryName`.

### Lesson

Empty structured fields are not automatically parsing failures. Interpret them against the original event ID and its available event-data fields.

---

## 5. Process GUID Correlation

### Observation

Process GUID values were enumerated during the investigation.

### Recommended correlation fields

- `ProcessGuid`
- `ProcessId`
- `ParentProcessGuid`
- `ParentImage`
- `Image`
- `CommandLine`
- `TimeCreated`

### Lesson

Process IDs can be reused. Process GUIDs provide a stronger reference for correlating process-related events.

Do not assume that every event generated during a controlled activity will have the same ProcessGuid. Different processes and event types may be involved.

---

## 6. SHA256 Manifest Generation – File Locking and Self-Inclusion

### Observation

The manifest-generation command initially attempted to include the manifest file in its own input while exporting to that same file.

This caused a file-access conflict.

### Corrected command

```powershell
$ManifestPath = "$LabRoot\evidence\sha256-manifest.csv"

Get-ChildItem "$LabRoot\evidence" -File -Recurse |
Where-Object { $_.FullName -ne $ManifestPath } |
Get-FileHash -Algorithm SHA256 |
Select-Object Path, Algorithm, Hash |
Export-Csv $ManifestPath
```

### Verification

```powershell
Import-Csv $ManifestPath |
Format-Table Path, Algorithm, Hash -AutoSize
```

### Lesson

The manifest must be excluded from its own input. Otherwise, the command may attempt to hash the file while it is being written.

If the export still fails, check whether the manifest is open in another application and close that application before retrying.

---

## 7. Evidence Interpretation

### Observation

The investigation contained both populated and empty CSV files.

### Recommended approach

For each evidence file, record:

- Whether the file exists.
- Whether it contains records.
- Which query generated it.
- The time range used.
- Whether the corresponding event type was configured.
- Its SHA256 hash.

### Lesson

Evidence integrity and telemetry completeness are separate questions.

A valid hash confirms that a file's contents can be checked for later changes. It does not establish that the collection was complete or that the data was interpreted correctly.
