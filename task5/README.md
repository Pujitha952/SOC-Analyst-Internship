# Task 5: Security Report and Documentation

**Incident IR-2026-1208-01**: compromise of web01 and files01 and exfiltration of 850 MB (8 Dec 2026, 10:02 to 11:03 IST).

Full report: [Task5_Security_Incident_Report.docx](Task5_Security_Incident_Report.docx)

## Attack timeline
![timeline](diagrams/incident_timeline.png)

## Attack path
![flow](diagrams/attack_flow.png)

## Splunk evidence (alerts by severity and rule)
![severity](screenshots/splunk_severity_rules.png)
![sources](screenshots/splunk_sources_timeline.png)

## Key numbers
- 13 alerts, 11 rules (3 Critical, 7 High, 3 Medium); 12 true positives, 1 false positive
- 24 failed SSH logins in 207 s, then success at 10:18:02
- First Critical alert 10:18 vs exfiltration 11:03 = **45 minutes** to respond
- 850,000,000 bytes sent to 203.0.113.77 on port 443

## Files
- `evidence/rules.spl`: the 11 Splunk detection searches
- `evidence/alerts.csv`: the 13 alerts
- `evidence/block_ip.py`: containment script (dry run by default)
- `diagrams/`: timeline and attack path
- Note: logs are synthetic lab data; analysis and detections are real.
