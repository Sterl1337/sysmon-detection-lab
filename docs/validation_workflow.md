# Validation Workflow

## Objective

Validate that a small Sysmon-focused rule set can identify interesting Windows events and produce analyst-readable output.

## Workflow

1. Capture or simulate Sysmon-style events
2. Store them in a small replayable dataset
3. Evaluate events against deterministic rule logic
4. Map detections to ATT&CK
5. Render an analyst-facing findings report

## Recommended follow-on work

- replace synthetic samples with sanitized real lab exports
- convert the detections into Sigma rules
- enrich findings with event IDs, hashes, and process ancestry notes
- compare the same events inside Wazuh or another SIEM
