# T1204 – User Execution Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1204 – User Execution**.

These rules target high-fidelity hunting signals where a user opens a malicious file or link that results in an interpreter or unexpected binary being launched. Focus is on the chain: attachment/link → Office/browser/email client → script or binary from a user-writable path (Downloads, Temp, AppData).

**Recommended usage**: Hunt on parent-child process relationships. Correlate with subsequent network connections or file writes in user directories. Convert with sigma-cli.

## Windows (`windows_office_browser_script.yml`)

Detects interpreters (powershell, cmd, wscript, cscript, mshta, etc.) or unexpected binaries spawned by Office applications, Outlook, or browsers. Strongest when the child process image is in a user-writable path or the command line shows download/execution patterns.

**Level**: high  
**Log source**: process_creation / windows  
**Sub-techniques**: T1204.001, T1204.002

## Linux (`linux_downloads_execution.yml`)

Detects execution of binaries or scripts from ~/Downloads, /tmp, or /var/tmp, especially when the parent is a browser, email client, or the process is a shell interpreting a downloaded file. Includes common paste-and-run patterns.

**Level**: medium  
**Log source**: process_creation / linux  
**Sub-techniques**: T1204.002

## macOS (`macos_downloads_terminal.yml`)

Detects Terminal, osascript, or shell interpreters executing content from ~/Downloads or /tmp, or paste-and-run patterns (e.g., curl | bash, python one-liners) launched from Terminal after a user downloads a file.

**Level**: medium  
**Log source**: process_creation / macos  
**Sub-techniques**: T1204.002, T1204.004

## Notes

- All rules are **experimental**. Baseline legitimate user behavior (installers, developer tools) and add path/parent allowlists.
- Highest value comes from correlating the initial user action (file open) with the subsequent interpreter spawn.
- Full command-line and parent-image logging is required.
