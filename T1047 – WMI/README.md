# T1047 – Windows Management Instrumentation (and Remote Execution Equivalents)

Cross-platform Sigma rules for MITRE ATT&CK **T1047 – Windows Management Instrumentation** (primarily Windows) and equivalent remote command execution patterns on Linux/macOS.

These rules focus on actionable hunting signals: WmiPrvSE spawning shells or unexpected binaries, remote WMI usage, and unexpected remote shells via SSH or orchestration tools.

**Recommended usage**: Hunt on parent-child relationships and remote execution indicators. Correlate with network activity (ports 135, 5985/5986 on Windows; SSH on others). Convert with sigma-cli and baseline legitimate management tools (SCCM, WinRM, Ansible, etc.).

## Windows (`windows_wmiprvse_shell.yml`)

Detects WmiPrvSE.exe spawning interpreters (powershell, cmd, etc.) or binaries from user-writable paths. Strong signal for remote WMI execution (lateral movement or post-exploitation).

**Level**: high  
**Log source**: process_creation / windows  
**Technique**: T1047

## Linux (`linux_ssh_remote_shell.yml`)

Detects unexpected shells spawned by sshd or remote command execution patterns that may indicate unauthorized remote shell activity (equivalent to remote WMI).

**Level**: medium  
**Log source**: process_creation / linux  
**Related**: T1021.004, T1059.004

## macOS (`macos_ssh_remote_shell.yml`)

Detects unexpected shells or interpreters spawned in the context of SSH sessions or remote orchestration, focusing on non-standard remote command execution.

**Level**: medium  
**Log source**: process_creation / macos  
**Related**: T1021.004, T1059

## Notes

- All rules are **experimental**. Filter known management hosts, jump servers, and legitimate automation (WinRM, Ansible, Chef, etc.).
- Highest value comes from correlating the spawn with remote source IP or unusual parent lineage.
- Full process creation telemetry with command line is required.
