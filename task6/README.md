# Task 6: Final Capstone Project

**Building, attacking and hardening a SOC detection pipeline.** Full report: [Task6_Final_Capstone_Report.docx](Task6_Final_Capstone_Report.docx)

## Headline result
My 11 original detection rules caught the attack they were written for, but **0 of 9 evasion variants**. After analysis, hardened rules (v2) detect **9 of 9**, with the same single false positive on the benign baseline. v2 was written after seeing the evasions, so this shows the fixes work, not that v2 is complete (see report section 7.5).

![results](diagrams/evasion_results.png)

## Architecture
![architecture](diagrams/tool_architecture.png)

## Incident used for investigation (IR-2026-1208-01)
![timeline](diagrams/incident_timeline.png)
![flow](diagrams/attack_flow.png)

## Evidence
![suricata](screenshots/suricata_run2_terminal.jpg)
![splunk](screenshots/splunk_severity_rules.png)

## Reproduce
```
cd evasion_lab
python3 evasion_lab.py logs
```

## Files
- `evasion_lab/`: test harness with rules v1 and v2, plus logs (synthetic lab data)
- `evidence/`: actual run output, Splunk rules, alerts, Suricata rules
- `diagrams/`, `screenshots/`: figures used in the report
