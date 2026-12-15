# Task 4: Security Tool Mastery Project

Tools used: **Splunk Enterprise** (SIEM) and **Suricata 8.0.8** (IDS) in a controlled lab. EDR, IPS, SOAR and threat intelligence were studied and compared.

## Results
- Suricata: 53,740 ET Open rules loaded and validated; 5 custom rules; first test 4 of 5 alerts, rule fixed (`http.uri` to `http.uri.raw`), second test 5 of 5
- Splunk: 1,251 events, 11 SPL rules, 13 alerts
- Correlation of network alerts (Suricata) and log alerts (Splunk), including time-zone conversion (EST to UTC to IST)

## Architecture
![Tool architecture](diagrams/tool_architecture.png)

## Suricata evidence (second run, 5 of 5 alerts)
![Suricata terminal](screenshots/suricata_run2_terminal.jpg)

## Splunk evidence
![Data ingested](screenshots/splunk_data_ingested.png)
![Severity and rules](screenshots/splunk_severity_rules.png)
![Sources and timeline](screenshots/splunk_sources_timeline.png)

## Files
- `Task4_Security_Tool_Mastery_Report.docx`: full report
- `suricata/local.rules`: custom rules (sid 1000001 to 1000005)
- `suricata/task4_run.sh`: test script
- `suricata/output_run1_*.txt`, `output_run2_*.txt`: real outputs of both test runs
- `suricata/setup_and_troubleshooting_log.txt`: install, rule update, config test, failed internet tests
