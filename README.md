# Sysmon Detection Lab

Portfolio project focused on Windows Sysmon-style telemetry, ATT&CK-aligned detection logic, and analyst-facing validation notes.

## What this project proves

- familiarity with Sysmon event fields and process telemetry
- basic detection engineering mindset
- transparent, deterministic detection logic
- ATT&CK mapping discipline
- analyst-style reporting and validation workflow

## Repository layout

```text
sysmon-detection-lab/
  README.md
  requirements.txt
  sample_events/
    sysmon_events.jsonl
  detections/
    detection_catalog.json
  scripts/
    evaluate_events.py
  reports/
    findings_report.md
  docs/
    detection_logic.md
    mitre_mapping.md
    validation_workflow.md
  diagrams/
    sysmon_detection_flow.mmd
  screenshots/
    README.md
```

## Included detections

- suspicious PowerShell execution
- encoded PowerShell command usage
- unusual parent-child process behavior using `rundll32.exe`

## How it works

1. Load `sample_events/sysmon_events.jsonl`
2. Evaluate each event against the detection catalog
3. Map matches to ATT&CK techniques
4. Generate an analyst-style report in `reports/findings_report.md`

## Run it

```powershell
python scripts/evaluate_events.py
```

## Portfolio note

Everything in this repository is lab-safe and synthetic. The events are designed to mimic Sysmon-style telemetry patterns for training and portfolio review, not to represent production incident evidence.
