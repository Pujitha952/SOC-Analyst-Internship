# Task 2: Hands-On Lab Implementation

Controlled SOC lab with two parts: a Kali Linux lab and a Splunk Enterprise lab. All attack data is simulated.

## Contents
- `Task2_Hands_On_Lab_Report.docx`: full lab report
- `kali/kali_lab_session.txt`: rsyslog setup, simulated events and Bash detections
- `logs/`: four lab log sources (1,251 events)
- `splunk/rules.spl` and `splunk/soc_dashboard.xml`: 11 detection rules and dashboard
- `screenshots/`: evidence

## Results
- 11 detection rules, 13 alerts, false positives reduced from 36.8% to 7.7%
- 3 alerts investigated with IOCs, severity and actions

## Screenshots
### Data ingested into Splunk
![Data ingested](screenshots/splunk_data_ingested.png)

### Dashboard overview
![Dashboard](screenshots/dashboard_overview.png)

### Alerts by severity and rule
![Severity and rules](screenshots/dashboard_severity_rules.png)

### Top sources and alert timeline
![Sources and timeline](screenshots/dashboard_sources_timeline.png)
