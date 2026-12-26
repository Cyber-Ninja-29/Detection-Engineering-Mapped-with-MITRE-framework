# T1003 – OS Credential Dumping Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1003 – OS Credential Dumping**.

These rules focus on actionable hunting signals: high-privilege process access to lsass.exe (Sysmon 10) or tools like procdump/comsvcs.dll (Windows); unexpected access to /etc/shadow, /proc/*/mem|environ of sensitive processes, or credential tools (Linux); security utility misuse, non-Apple processes opening login.keychain, or browser credential store access (macOS).

**Note**: True memory dumping is strongest on Windows. On Unix-like systems the emphasis is on credential file access and process memory reads.

**Recommended usage**: Correlate with unexpected parent processes (browsers, email clients, user-writable paths). Convert with sigma-cli and baseline legitimate admin/AV tools.

## Windows (`windows_lsass_access_dump.yml`)

Detects process access to lsass.exe with high GrantedAccess values (Sysmon Event 10) or known dump techniques (procdump, comsvcs.dll MiniDump via rundll32).

**Level**: high  
**Log source**: process_access / windows  
**Sub-technique**: T1003.001

## Linux (`linux_shadow_proc_cred_access.yml`)

Detects access to /etc/shadow, /proc/*/mem or environ of sensitive processes, or tools associated with credential dumping (e.g., mimipenguin-style reads) from unexpected contexts.

**Level**: high  
**Log source**: file_event / process_creation / linux  
**Sub-technique**: T1003.008 / T1003.007

## macOS (`macos_keychain_security_misuse.yml`)

Detects misuse of the `security` utility (dump-keychain, find-generic-password with -w/-g on sensitive services) or non-Apple processes opening login.keychain / browser credential stores.

**Level**: high  
**Log source**: process_creation / file_event / macos  
**Sub-technique**: T1003.001 / T1555.001

## Notes

- All rules are **experimental**. Filter known AV/EDR, legitimate admin scripts, and package managers.
- Highest value comes from correlating the access with suspicious parent processes or user-writable execution paths.
- Full process_access (Sysmon), file_event, and process_creation telemetry is recommended.
