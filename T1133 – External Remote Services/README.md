# T1133 – External Remote Services Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1133 – External Remote Services**.

Adversaries use external remote services (VPN, RDP, SSH, Citrix, etc.) to gain or maintain access. These rules focus on the authentication and client-process signals that indicate such activity. The highest-fidelity detections come from correlating these events with behavioral analytics (geo/ASN anomalies, impossible travel, off-hours activity, concurrent sessions, password spray followed by success, non-standard clients).

All rules are marked **experimental**. Baseline known jump hosts, VPN pools, MSP ranges, and service accounts before production use.

## Windows – Successful Remote Interactive Logon from Non-Private IP (`windows_rdp_logon_nonprivate.yml`)

**Purpose**: Detects Event ID 4624 with LogonType 10 (RemoteInteractive). This is the canonical Windows event for RDP sessions.

**Detection logic**:
- Matches successful logons of type 10.
- Explicitly excludes private IPv4 ranges (RFC1918), loopback, link-local, private IPv6, null/empty IpAddress, and computer accounts (names ending in `$`).
- The remaining hits are logons whose source address is public or otherwise non-private — a strong indicator of external remote access.

**Why it matters**: Public-IP type-10 logons are one of the highest-signal single events for T1133. They are especially valuable when the account does not normally use RDP, the source is a new ASN/country, or the logon occurs outside business hours.

**Recommended correlations**:
- Same user authenticating from two geographically distant locations within a short window.
- Multiple failed logons (4625) from the same source immediately before success.
- Privileged account + type 10 + off-hours.
- Source IP belonging to a hosting provider, anonymizer, or previously unseen ASN.

**Level**: medium  
**Log source**: Windows Security (Event ID 4624)

## Windows – Remote Desktop Client Execution (`windows_mstsc_execution.yml`)

**Purpose**: Detects execution of `mstsc.exe` (the built-in Remote Desktop client).

**Detection logic**:
- Matches process creation where the image or OriginalFileName is `mstsc.exe`.
- Filters a common legitimate WSL case to reduce noise.

**Why it matters**: Client-side visibility is useful for hunting lateral movement or for correlating with server-side type-10 logons. Unusual parent processes (browsers, Office, scripts) or command-line flags (`/v`, local `.rdp` files) raise suspicion.

**Level**: low  
**Log source**: process_creation (Sysmon, Security 4688, EDR)

## Linux – Successful SSH Authentication from Non-Private Source (`linux_ssh_success_nonprivate.yml`)

**Purpose**: Detects successful SSH logins recorded in auth/sshd logs.

**Detection logic**:
- Matches common success strings (`Accepted password`, `Accepted publickey`, `session opened for user`).
- Conceptually excludes private source ranges (apply via SIEM CIDR lookup or enrichment for best results).

**Why it matters**: SSH is the primary external remote service on Linux. Success from a non-private IP, especially combined with unusual client strings, off-hours timing, or preceding failures, is a classic T1133 indicator.

**Recommended correlations**:
- Password spray patterns (many failures from one source, then success).
- New country/ASN for the user.
- Concurrent sessions for the same account.
- Immediate sudo or lateral movement after the login.

**Level**: low  
**Log source**: auth / sshd (syslog, journald, or auditd)

## macOS – SSH or Remote Authentication Activity (`macos_ssh_auth.yml`)

**Purpose**: Detects SSH daemon or authentication success events on macOS.

**Detection logic**:
- Matches keywords associated with sshd and successful authentication in Unified Log / authd.

**Why it matters**: Provides coverage for macOS hosts that expose SSH or other remote authentication. Same correlation strategy as Linux applies.

**Level**: low  
**Log source**: auth (Unified Log / authd / sshd)

## Implementation Notes

1. Convert the rules with [sigma-cli](https://github.com/SigmaHQ/sigma) to your SIEM.
2. Enrich source IPs with geo, ASN, and reputation data.
3. Build higher-order correlation rules on top of these building blocks for impossible travel, spray-then-success, off-hours privileged use, and concurrent sessions.
4. Maintain an allowlist of known jump hosts, VPN concentrators, and approved automation sources.
5. VPN gateway and cloud IdP logs (Entra, Okta, etc.) are complementary and often higher-signal than host-level events alone.

Generated for the Detection Engineering Mapped with MITRE ATT&CK Framework project.
