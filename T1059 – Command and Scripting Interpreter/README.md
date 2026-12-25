# T1059 – Command and Scripting Interpreter Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1059 – Command and Scripting Interpreter**.

These rules focus on actionable hunting signals: interpreters (PowerShell, cmd, bash/sh, python, osascript) launched by browsers, email clients, Office applications, or from user-writable paths. They prioritize high-fidelity patterns such as encoded commands, download cradles, reverse shells, and in-memory execution over generic process starts.

**Recommended usage**: Convert with sigma-cli and hunt on parent process lineage + command-line content. Correlate with network activity and file creation in user-writable locations.

## Windows (`windows_powershell_encoded_download.yml`)

Detects PowerShell (or pwsh) with base64-encoded commands combined with download cradles (`DownloadString`, `IEX`, `Invoke-WebRequest`) or high-entropy patterns. Strong signal when parent is a browser, Outlook, or process in `%TEMP%`/`AppData`.

**Level**: high  
**Log source**: process_creation / windows  
**Sub-technique**: T1059.001

## Windows (`windows_cmd_anomalies.yml`)

Detects cmd.exe anomalies: unusual parents (browsers, email clients), high-entropy command lines, or suspicious switches often seen in living-off-the-land chains.

**Level**: medium  
**Log source**: process_creation / windows  
**Sub-technique**: T1059.003

## Linux (`linux_shell_abuse.yml`)

Detects bash/sh/zsh/python/perl one-liners or reverse-shell patterns (netcat, /dev/tcp, base64 decode + exec) especially when parent is unusual (web server, browser, or user-writable binary). Designed for auditd execve or equivalent process logs with full command line.

**Level**: high  
**Log source**: process_creation / linux  
**Sub-technique**: T1059.004

## macOS (`macos_osascript_abuse.yml`)

Detects osascript (AppleScript/JXA) execution with `-e` or `.js`/`.scpt` when parent is Terminal, an unsigned process, a browser, or a user-writable path. Also covers similar shell abuse patterns.

**Level**: medium  
**Log source**: process_creation / macos  
**Sub-technique**: T1059.002

## Notes

- All rules are **experimental**. Tune parent-process allowlists for your environment (known admin tools, legitimate installers).
- Highest value comes from parent-child correlation and subsequent network or file-write activity.
- Enable full command-line logging (Sysmon Event 1, auditd, macOS process telemetry) for effective use.
