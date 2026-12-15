# T1078 – Valid Accounts Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1078 – Valid Accounts**.

These rules capture authentication and privileged activity that can indicate abuse of legitimate credentials. The strongest detections for this technique come from correlating these events with behavioral signals (impossible travel, off-hours privileged logons, new devices/geos, MFA failures followed by success, anomalous authentication volume). Cloud/IdP logs (Entra, Okta) are especially high-value and platform-agnostic.

**Recommended usage**: Ingest the events below, then build SIEM or IdP correlation rules on top for the behavioral patterns.

## Windows (`windows_logon.yml`)

Detects successful logons (Event ID 4624) of logon type 3 (network) or 10 (remote interactive). Filters out computer and system accounts. Useful baseline for remote access that can be enriched with geo, time, and MFA context.

**Level**: low  
**Log source**: `security` / `windows`

## Windows (`windows_sensitive_group.yml`)

Detects membership changes or activity involving sensitive groups (Administrators, Domain Admins, etc.). Pair with logon events for privilege-related valid account abuse.

**Level**: medium  
**Log source**: `security` / `windows`

## Linux (`linux_ssh.yml`)

Detects successful SSH authentications (password or public key) and session opens from auth logs. Correlate with unusual source IPs, off-hours activity, and subsequent sudo usage.

**Level**: low  
**Log source**: `auth` / `linux`

## Linux (`linux_sudo.yml`)

Detects sudo executions. Useful when correlated with the originating SSH session or unusual timing.

**Level**: low  
**Log source**: `auth` / `linux`

## macOS (`macos_auth.yml`)

Detects authentication-related activity from authd, Unified Log, or sshd. Correlate with device, geo, and MFA signals.

**Level**: low  
**Log source**: `auth` / `macos`

## Notes

- All rules are marked **experimental**. Baseline and filter known jump hosts, service accounts, and automation.
- Pure single-event rules have lower fidelity; the high-value detections for T1078 are the behavioral correlations listed in the technique description.
- Convert with [sigma-cli](https://github.com/SigmaHQ/sigma) to your SIEM.

Generated for the Threat Detection project.
