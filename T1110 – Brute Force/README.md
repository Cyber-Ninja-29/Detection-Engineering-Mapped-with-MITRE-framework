# T1110 – Brute Force Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1110 – Brute Force**.

These rules focus on actionable hunting signals: high volume of failed authentications (Windows Event 4625, Linux auth/sshd logs, macOS authd) and password spray patterns (many distinct accounts from one source).

**Recommended usage**: Use as base rules for correlation (event_count or value_count) in your SIEM. Correlate failed logons with subsequent successful logons (4624 / Accepted) from the same source. Filter known scanners, jump hosts, and terminal servers.

## Windows (`windows_failed_logon_4625.yml`)

Detects Event ID 4625 (An account failed to log on), focusing on network/RDP logons (LogonType 3/10) with bad password SubStatus (0xC000006A). Suitable as base for high-volume or spray correlations.

**Level**: medium  
**Log source**: security / windows  
**Sub-technique**: T1110.001 / T1110.003

## Linux (`linux_auth_failed_ssh.yml`)

Detects authentication failures in auth/sshd logs (Failed password, Invalid user, authentication failure) from unexpected sources.

**Level**: medium  
**Log source**: auth / sshd / linux  
**Sub-technique**: T1110

## macOS (`macos_authd_failed_login.yml`)

Detects failed authentication attempts via authd or related unified logs / process events involving security or login failures.

**Level**: medium  
**Log source**: process_creation / macos (or unified log)  
**Sub-technique**: T1110

## Notes

- All rules are **experimental**. High-volume detection is best implemented via Sigma correlation rules (event_count by IpAddress or value_count of TargetUserName).
- Password spray = many distinct accounts from one source; brute force = many failures against one account.
- Correlate with successful logon after failures for higher fidelity.
- Filter legitimate scanners, misconfigured scripts, and multi-user systems.
