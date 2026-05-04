from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EVENTS_PATH = ROOT / "sample_events" / "sysmon_events.jsonl"
CATALOG_PATH = ROOT / "detections" / "detection_catalog.json"
REPORT_PATH = ROOT / "reports" / "findings_report.md"


def load_events() -> list[dict]:
    events: list[dict] = []
    for line in EVENTS_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        events.append(json.loads(line))
    return events


def load_catalog() -> list[dict]:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def lower(value: str | None) -> str:
    return (value or "").lower()


def match_detection(event: dict, detection_id: str) -> bool:
    image = lower(event.get("Image"))
    command_line = lower(event.get("CommandLine"))
    parent_image = lower(event.get("ParentImage"))
    event_id = event.get("EventID")

    if detection_id == "SYM-100":
        return (
            event_id == 1
            and image.endswith("powershell.exe")
            and any(token in command_line for token in ("bypass", "hidden", "nop"))
        )

    if detection_id == "SYM-110":
        return (
            event_id == 1
            and image.endswith("powershell.exe")
            and any(token in command_line for token in ("-enc", "-encodedcommand"))
        )

    if detection_id == "SYM-120":
        return (
            event_id == 1
            and image.endswith("rundll32.exe")
            and not (
                parent_image.endswith("explorer.exe")
                or parent_image.endswith("svchost.exe")
            )
        )

    return False


def build_findings(events: list[dict], catalog: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for event in events:
        for detection in catalog:
            if match_detection(event, detection["id"]):
                findings.append(
                    {
                        "time": event.get("UtcTime", "unknown"),
                        "host": event.get("Computer", "unknown"),
                        "user": event.get("User", "unknown"),
                        "image": event.get("Image", "unknown"),
                        "command_line": event.get("CommandLine", ""),
                        "parent_image": event.get("ParentImage", ""),
                        "detection_id": detection["id"],
                        "title": detection["title"],
                        "severity": detection["severity"],
                        "mitre": ", ".join(detection["mitre"]),
                    }
                )
    return findings


def render_report(findings: list[dict]) -> str:
    lines = [
        "# Sysmon Detection Findings",
        "",
        "## Summary",
        "",
        f"- Events reviewed: `{len(load_events())}`",
        f"- Findings generated: `{len(findings)}`",
        "",
        "## Findings",
        "",
    ]

    for finding in findings:
        lines.extend(
            [
                f"### {finding['detection_id']} - {finding['title']}",
                "",
                f"- Time: `{finding['time']}`",
                f"- Host: `{finding['host']}`",
                f"- User: `{finding['user']}`",
                f"- Severity: `{finding['severity']}`",
                f"- ATT&CK: `{finding['mitre']}`",
                f"- Image: `{finding['image']}`",
            ]
        )

        if finding["parent_image"]:
            lines.append(f"- Parent Image: `{finding['parent_image']}`")
        if finding["command_line"]:
            lines.append(f"- Command Line: `{finding['command_line']}`")

        lines.extend(
            [
                "",
                "Analyst note: This event matched deterministic training logic and should be reviewed alongside host context, process ancestry, and expected administrative activity before escalation.",
                "",
            ]
        )

    return "\n".join(lines)


def main() -> None:
    events = load_events()
    catalog = load_catalog()
    findings = build_findings(events, catalog)
    REPORT_PATH.write_text(render_report(findings), encoding="utf-8")
    print(f"Wrote {len(findings)} findings to {REPORT_PATH}")


if __name__ == "__main__":
    main()
