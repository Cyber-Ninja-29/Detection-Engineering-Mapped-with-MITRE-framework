# T1021 – Remote Services Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1021 – Remote Services**.

These rules focus on actionable hunting signals for lateral movement via RDP, SMB/Admin Shares, and SSH, with emphasis on multi-host authentication patterns from a single account in short succession.

**Key focus**: Remote sessions or authentication originating from or leading to interpreters launched by browsers, email clients, or user-writable paths. Avoid generic logons.

## Windows (`windows_remote_services.yml`)

Detects RDP (LogonType 10) and SMB/Admin share access (Event 5145) that may indicate multi-host authentication patterns. Includes notes for correlation on account authenticating to many hosts.

**Level**: medium  
**Log source**: security / windows  
**Sub-techniques**: T1021.001, T1021.002

## Linux (`linux_remote_services.yml`)

Detects SSH lateral movement indicators (unusual remote shell sessions, ProxyJump, or shells from unexpected parents/user-writable paths).

**Level**: medium  
**Log source**: process_creation / linux  
**Sub-techniques**: T1021.004

## macOS (`macos_remote_services.yml`)

Detects SSH-related remote shell sessions or unusual remote activity from user-writable paths.

**Level**: medium  
**Log source**: process_creation / macos  
**Sub-techniques**: T1021.004

## Notes

- All rules are **experimental**. Multi-host authentication is best detected via SIEM correlation (same account, many hosts, short time window).
- Filter known jump hosts, management systems, and legitimate admin activity.
- Correlate with subsequent process creation from remote sessions.
