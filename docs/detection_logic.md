# Detection Logic

This project uses transparent matching rules instead of opaque scoring.

## Current checks

- suspicious PowerShell execution using `Bypass`, `Hidden`, or `NoProfile` style flags
- encoded PowerShell command usage
- unusual `rundll32.exe` parent-child behavior

## Why these checks matter

- PowerShell remains common in both administration and attacker tradecraft, so context matters.
- encoded command execution is a useful triage signal because it often hides the true command content.
- `rundll32.exe` is a well-known living-off-the-land binary and becomes more interesting when launched by unusual parent processes.

## Intended use

This project is designed for training, portfolio demonstration, and interview discussion about basic Windows telemetry-driven detection engineering.
