# T1087 / T1082 – Account / System Information Discovery Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1087 – Account Discovery** and **T1082 – System Information Discovery**.

These rules focus on actionable hunting signals for discovery commands (net user, whoami, systeminfo, id, cat /etc/passwd, etc.) especially when launched from interpreters spawned by browsers, email clients, or user-writable paths, or from non-admin contexts after initial compromise.

**Key focus**: Discovery activity originating from unusual parents (browsers, email clients, temp/Downloads paths) rather than legitimate admin shells.

## Windows (`windows_discovery.yml`)

Detects classic Windows discovery commands (`net user`, `whoami /all`, `systeminfo`, PowerShell `Get-AD*`) from suspicious parent processes or user-writable paths.

**Level**: medium  
**Log source**: process_creation / windows  
**Techniques**: T1087, T1082

## Linux (`linux_discovery.yml`)

Detects Linux discovery commands (`id`, `cat /etc/passwd`, `uname -a`, `hostname`) from unusual parents or user-writable locations.

**Level**: medium  
**Log source**: process_creation / linux  
**Techniques**: T1087, T1082

## macOS (`macos_discovery.yml`)

Detects macOS discovery commands (`id`, `dscl`, `system_profiler`, `whoami`) from suspicious parents or user-writable paths.

**Level**: medium  
**Log source**: process_creation / macos  
**Techniques**: T1087, T1082

## Notes

- All rules are **experimental**. High-fidelity when combined with parent process context (browser, email client, or temp path).
- Filter known admin tools and legitimate inventory scripts.
- Correlate with subsequent actions after discovery.
