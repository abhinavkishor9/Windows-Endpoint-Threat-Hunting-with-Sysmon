# Investigation Timeline 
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

