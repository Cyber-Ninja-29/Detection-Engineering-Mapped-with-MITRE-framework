# T1105 – Ingress Tool Transfer Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1105 – Ingress Tool Transfer**.

These rules focus on actionable hunting signals for unexpected downloads via curl, wget, python, PowerShell WebClient, certutil, or bitsadmin to temp/user-writable paths, especially when launched by browsers, email clients, or from user-writable locations, and ideally followed by execution.

**Key focus**: Download tools or interpreters spawned from browsers, email clients, or user-writable paths writing to Temp/Downloads.

## Windows (`windows_ingress_tool_transfer.yml`)

Detects PowerShell WebClient/Invoke-WebRequest, certutil, bitsadmin, or curl downloading to user-writable paths from suspicious parents.

**Level**: medium  
**Log source**: process_creation / windows  
**Technique**: T1105

## Linux (`linux_ingress_tool_transfer.yml`)

Detects curl, wget, or python downloads to /tmp or user-writable paths from unusual parents.

**Level**: medium  
**Log source**: process_creation / linux  
**Technique**: T1105

## macOS (`macos_ingress_tool_transfer.yml`)

Detects curl, wget, or python downloads to /tmp or Downloads from suspicious parents.

**Level**: medium  
**Log source**: process_creation / macos  
**Technique**: T1105

## Notes

- All rules are **experimental**. Correlate with subsequent process execution of the downloaded file for higher fidelity.
- Filter known update mechanisms and legitimate admin tools.
- Network + process correlation is recommended in the SIEM.
