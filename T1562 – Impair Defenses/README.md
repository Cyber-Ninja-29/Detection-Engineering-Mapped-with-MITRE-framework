# T1562 – Impair Defenses Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1562 – Impair Defenses**.

These rules focus on actionable hunting signals: stopping/disabling security agents, log clearing, unloading system extensions, and related defense impairment activities.

**Key focus**: Activity originating from interpreters launched by browsers, email clients, or user-writable paths. Avoid generic process kills or service changes.

## Windows (`windows_impair_defenses.yml`)

Detects Event 1102 (Security log cleared), service stops of common AV/EDR, and process creation related to disabling security tools (e.g., Defender exclusions or service stops) from unusual parents.

**Level**: high  
**Log source**: security / process_creation / windows  
**Sub-techniques**: T1562.001, T1562.002

## Linux (`linux_impair_defenses.yml`)

Detects killing of security processes, modification of audit rules (auditctl -D), and unloading of kernel modules from unexpected sources.

**Level**: high  
**Log source**: process_creation / linux  
**Sub-techniques**: T1562.001, T1562.012

## macOS (`macos_impair_defenses.yml`)

Detects unloading of system extensions / security agents via launchctl, modification of TCC, and related defense impairment from user-writable paths or unusual parents.

**Level**: high  
**Log source**: process_creation / macos  
**Sub-techniques**: T1562.001

## Notes

- All rules are **experimental**. Filter legitimate admin activity, known maintenance windows, and signed security tools.
- Correlate with subsequent malicious activity (e.g., process injection, credential access) for higher fidelity.
- Windows Event 1102 is high-signal regardless of method used to clear the log.
