# T1053 – Scheduled Task/Job Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1053 – Scheduled Task/Job**.

These rules focus on actionable hunting signals: new scheduled tasks (Event 4698) or schtasks from temp/user-writable paths or with encoded commands (Windows); new/modified cron entries or systemd timers pointing to user-writable paths (Linux); new LaunchAgents/LaunchDaemons plists (especially RunAtLoad/KeepAlive) or launchctl activity in user-writable locations (macOS).

**Recommended usage**: Correlate task/cron/plist creation with subsequent interpreter execution. Convert with sigma-cli and baseline legitimate automation.

## Windows (`windows_scheduled_task_suspicious.yml`)

Detects new scheduled tasks (Security Event 4698) or schtasks.exe /create where the action references temp paths, user-writable locations, or encoded/PowerShell commands.

**Level**: high  
**Log source**: security / process_creation / windows  
**Sub-technique**: T1053.005

## Linux (`linux_cron_systemd_user_writable.yml`)

Detects creation or modification of cron files (/etc/cron*, /var/spool/cron) or systemd timers/services whose ExecStart points to user-writable paths (/tmp, ~/Downloads, /home/*). Requires file_event or auditd watches.

**Level**: medium  
**Log source**: file_event / linux  
**Sub-technique**: T1053.003

## macOS (`macos_launchagent_user_writable.yml`)

Detects creation of LaunchAgents or LaunchDaemons plists in user-writable locations (especially those containing RunAtLoad or KeepAlive) or launchctl load/start of such plists.

**Level**: medium  
**Log source**: file_event / process_creation / macos  
**Sub-technique**: T1053.003 / T1543.001

## Notes

- All rules are **experimental**. Filter known management tools, package managers, and legitimate user automation.
- Highest value comes from correlating the scheduled item with later interpreter or binary execution from the same path.
- Full file-event and process-creation telemetry is recommended.
