# T1566 – Phishing Detection Rules

Cross-platform Sigma rules implementing the detection idea for MITRE ATT&CK **T1566 – Phishing**.

These rules detect the process-creation side of phishing: a user opens an attachment or clicks a link (Office / browser / email client) and a suspicious child process (script host, interpreter, LOLBin) is spawned shortly afterward.

**Recommended usage**: Correlate these process events with email gateway / sandbox alerts in a short time window (1–5 minutes) on the same user/host for higher-fidelity detection.

## Windows (`windows.yml`)

This rule looks for process creation events on Windows where a parent process is a common Office app (Word, Excel, Outlook, OneNote, etc.) or browser (Chrome, Edge, Firefox, etc.) and the child process is a script host or LOLBin (`powershell.exe`, `mshta.exe`, `wscript.exe`, `cmd.exe`, `certutil.exe`, etc.).

It raises the score when the command line also contains typical phishing payload indicators (`-enc`, `downloadstring`, `javascript:`, `https://`, `iex`, `.hta`, etc.). Basic filters try to ignore common legitimate Office update and browser-helper noise. The idea is to catch the moment a user opens a phishing attachment or link and the payload starts executing.

**Level**: high  
**Log source**: `process_creation` / `windows`

## Linux (`linux.yml`)

Detects browsers (Firefox, Chrome, Chromium, Brave, etc.) or email clients (Thunderbird, Evolution, etc.) spawning shells, Python, `curl`, `wget`, Perl, Ruby, Node, etc. It prefers cases where the command line contains URLs, `eval`, `base64`, or `python -c` / `bash -c`. A light filter reduces pure development noise.

**Level**: medium  
**Log source**: `process_creation` / `linux`

## macOS (`macos.yml`)

Same pattern for Safari, Chrome, Firefox, Mail.app, etc., spawning shells, Python, `curl`, `wget`, or `osascript`. It requires a suspicious command-line indicator to fire.

**Level**: medium  
**Log source**: `process_creation` / `macos`

## Notes

- All rules are marked **experimental**. Baseline and tune filters for your environment before production use.
- Convert with [sigma-cli](https://github.com/SigmaHQ/sigma) to your SIEM.
- These cover the execution chain after user interaction. Pair them with email open/click events for the full correlation described in the original methodology.

Generated for the Threat Detection project.
