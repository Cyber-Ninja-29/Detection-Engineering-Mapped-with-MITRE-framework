# T1486 + T1490 – Data Encrypted for Impact + Inhibit System Recovery Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1486 – Data Encrypted for Impact** and **T1490 – Inhibit System Recovery**.

These rules focus on actionable hunting signals for recovery inhibition (deletion of backups/snapshots) and precursors to mass encryption, especially when launched by browsers, email clients, or from user-writable paths.

**Key focus**: Tools that delete volume shadow copies, backups, or snapshots, or create ransom notes, from suspicious parent processes.

## Windows (`windows_ransomware_inhibit.yml`)

Detects vssadmin, wmic shadowcopy, wbadmin, or bcdedit commands that delete backups/shadows, or ransom note creation, from suspicious parents.

**Level**: high  
**Log source**: process_creation / windows  
**Techniques**: T1486, T1490

## Linux (`linux_ransomware_inhibit.yml`)

Detects deletion of snapshots, backup directories, or use of filesystem encryption tools from unusual parents or user-writable paths.

**Level**: high  
**Log source**: process_creation / linux  
**Techniques**: T1486, T1490

## macOS (`macos_ransomware_inhibit.yml`)

Detects interference with Time Machine or backup deletion, plus ransom note indicators, from user-writable paths or browser/Mail parents.

**Level**: high  
**Log source**: process_creation / macos  
**Techniques**: T1486, T1490

## Notes

- All rules are **experimental**. EDR ransomware behavioral detections are highly effective across platforms; these rules supplement them.
- Mass file encryption is best detected via EDR file-event volume and extension changes.
- Filter known backup and admin tools.
