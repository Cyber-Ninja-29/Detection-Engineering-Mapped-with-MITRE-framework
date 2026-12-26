# T1547 – Boot or Logon Autostart Execution Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1547 – Boot or Logon Autostart Execution**.

These rules focus on actionable hunting signals: Run keys and Startup folder items pointing to user-writable or temp paths / interpreters (Windows); modifications to shell profiles, XDG autostart, systemd user units, or ld.so.preload from user-writable locations (Linux); LaunchAgents, Login Items, shell profiles, or dylib indicators in user-writable paths (macOS).

**Recommended usage**: Correlate autostart modifications with subsequent interpreter or unexpected binary execution. Convert with sigma-cli and baseline legitimate software installers and package managers.

## Windows (`windows_run_key_startup_suspicious.yml`)

Detects registry modifications to Run / RunOnce keys or file creations in Startup folders where the target points to temp/user-writable paths or involves scripts/interpreters.

**Level**: high  
**Log source**: registry_set / file_event / windows  
**Sub-technique**: T1547.001

## Linux (`linux_shell_profile_xdg_ldpreload.yml`)

Detects creation or modification of shell profiles (~/.bashrc, /etc/profile*), XDG autostart .desktop files, systemd user units, or /etc/ld.so.preload when content or path involves user-writable locations or interpreters.

**Level**: medium  
**Log source**: file_event / linux  
**Sub-technique**: T1547.004 / T1546.004

## macOS (`macos_launchagent_login_shell.yml`)

Detects creation of LaunchAgents/LaunchDaemons plists, Login Items, or shell profile modifications in user-writable locations, especially those launching interpreters or unsigned binaries.

**Level**: medium  
**Log source**: file_event / macos  
**Sub-technique**: T1547.001 / T1543.001

## Notes

- All rules are **experimental**. Filter known installers, package managers (apt, brew, etc.), and legitimate admin tools.
- Highest value comes from correlating the autostart artifact with later process execution from the same path or parent.
- Full registry, file_event, and process-creation telemetry is recommended.
