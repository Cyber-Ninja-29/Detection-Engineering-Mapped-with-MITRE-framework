# Detection Engineering Mapped with MITRE ATT&CK Framework

A growing collection of detection rules mapped to MITRE ATT&CK techniques.  
The goal is to provide practical, cross-platform Sigma rules with clear explanations, so detection engineers can understand both the *what* and the *why* behind each detection.

## Project Goals

- Map detections directly to MITRE ATT&CK techniques
- Provide Sigma rules for Windows, Linux, and macOS where relevant
- Include brief, practical explanations for each rule
- Focus on high-signal detection ideas that can be correlated with other telemetry (email, WAF, IdP, etc.)
- Keep rules experimental and tunable so they can be adapted to different environments

## Current Coverage

| Technique | Name                                      | Folder                                      |
|-----------|-------------------------------------------|---------------------------------------------|
| T1566     | Phishing                                  | `T1566-Phishing/`                           |
| T1190     | Exploit Public-Facing Application         | `T1190 – Exploit Public-Facing Application/` |
| T1078     | Valid Accounts                            | `T1078 – Valid Accounts/`                   |

Each technique folder contains:
- One or more Sigma YAML rules (per OS where applicable)
- A `README.md` with a short explanation of the detection logic

## How to Use

1. Browse the technique folder of interest.
2. Review the `README.md` for context and recommended correlations.
3. Convert the Sigma rules to your SIEM using [sigma-cli](https://github.com/SigmaHQ/sigma).
4. Tune filters and false-positive lists based on your environment baseline.
5. Layer behavioral correlations (impossible travel, short time-window joins with email/WAF/IdP logs, etc.) on top of the process/authentication events for higher fidelity.

## Status

This is an ongoing project. Rules are marked **experimental** and will continue to be expanded and refined.  
More techniques and improvements will be added over time.

## Contributing / Feedback

Suggestions for additional techniques, improvements to existing rules, or better correlation ideas are welcome.  
Open an issue or submit a pull request.

---

Created as part of a Detection Engineering practice focused on practical, MITRE-mapped detections.
