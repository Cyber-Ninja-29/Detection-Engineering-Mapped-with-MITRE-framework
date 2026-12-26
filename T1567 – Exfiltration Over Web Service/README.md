# T1567 – Exfiltration Over Web Service Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1567 – Exfiltration Over Web Service**.

These rules focus on actionable hunting signals for staging (archive creation) followed by uploads to cloud storage services (Dropbox, Google Drive, OneDrive, AWS S3, etc.) via tools or interpreters, especially when launched by browsers, email clients, or from user-writable paths.

**Key focus**: Archive tools or upload utilities (rclone, aws cli, curl, PowerShell) writing large archives or uploading from Temp/Downloads, with suspicious parent processes.

## Windows (`windows_exfil_web.yml`)

Detects archive creation (rar, 7z, zip) or cloud upload tools (rclone, aws, PowerShell) targeting cloud endpoints from suspicious parents or user-writable paths.

**Level**: medium  
**Log source**: process_creation / windows  
**Technique**: T1567

## Linux (`linux_exfil_web.yml`)

Detects tar/zip staging or curl/rclone/aws uploads to cloud services from unusual parents or user-writable locations.

**Level**: medium  
**Log source**: process_creation / linux  
**Technique**: T1567

## macOS (`macos_exfil_web.yml`)

Detects zip/tar staging or curl/rclone uploads to cloud endpoints from user-writable paths or browser/Mail parents.

**Level**: medium  
**Log source**: process_creation / macos  
**Technique**: T1567

## Notes

- All rules are **experimental**. Highest fidelity comes from correlating with large outbound network transfers (proxy/firewall/DLP) and subsequent process activity.
- Filter known backup tools and legitimate admin activity.
- Volume-based detection is best done in network/proxy logs; these rules cover the process side.
