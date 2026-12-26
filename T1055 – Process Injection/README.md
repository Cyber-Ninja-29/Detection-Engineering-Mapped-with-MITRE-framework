# T1055 – Process Injection Detection Rules

Cross-platform Sigma rules for MITRE ATT&CK **T1055 – Process Injection**.

These rules focus on actionable hunting signals: cross-process memory writes, remote thread creation, and injection into browsers/system processes. Strongest visibility is via EDR; native options include Sysmon 8/10 on Windows, auditd/file_event on Linux, and ESF on macOS.

**Key focus**: Injection from or into interpreters launched by browsers, email clients, or user-writable paths. Avoid generic process access.

## Windows (`windows_sysmon_injection.yml`)

Detects Sysmon Event 8 (CreateRemoteThread) and Event 10 (ProcessAccess) with injection-related access masks (PROCESS_VM_WRITE, PROCESS_CREATE_THREAD, etc.) targeting browsers, lsass, or system processes from unusual sources (e.g., Office, browsers, Temp paths).

**Level**: high  
**Log source**: process_access / create_remote_thread / windows  
**Sub-techniques**: T1055.001, T1055.002, T1055.003, T1055.012

## Linux (`linux_proc_mem_injection.yml`)

Detects process injection via `/proc/*/mem` writes (e.g., `dd` of=/proc/*/mem) or ptrace-related activity from unexpected parents/user-writable paths. Requires auditd or EDR process/file telemetry.

**Level**: high  
**Log source**: process_creation / file_event / linux  
**Sub-techniques**: T1055.008, T1055.009

## macOS (`macos_esf_injection.yml`)

Detects process injection indicators via ESF (ptrace, remote thread create, task_for_pid related) or process_creation involving injection tools, especially from user-writable paths or into browsers/system processes.

**Level**: high  
**Log source**: process_creation / process_access / macos (ESF)  
**Sub-techniques**: T1055

## Notes

- All rules are **experimental**. Process injection has strong EDR coverage; these rules provide SIEM/hunting baselines.
- Filter known debuggers (gdb, lldb), security tools, and legitimate admin activity.
- Correlate with subsequent suspicious behavior (shells, network connections) from the target process.
- Windows: Filter high-volume Sysmon 10; focus on sensitive targets + high access masks.
