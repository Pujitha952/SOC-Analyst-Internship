#!/bin/bash
# Task 4 lab: start Suricata with custom rules on the loopback interface, generate test attacks, show alerts
sudo pkill suricata; sleep 3; sudo rm -f /var/run/suricata.pid
sudo truncate -s 0 /var/log/suricata/fast.log /var/log/suricata/eve.json
sudo suricata -c /etc/suricata/suricata.yaml -S ~/local.rules -i lo -k none -D
sleep 20
echo "=== engine ==="; sudo grep -E "rules successfully loaded|Engine started" /var/log/suricata/suricata.log | tail -3
python3 -m http.server 8080 --bind 127.0.0.1 >/dev/null 2>&1 &
SRV=$!
sleep 2
echo "=== test traffic sent at (local time) ==="; date; date -u
curl -s -A "sqlmap/1.7" http://127.0.0.1:8080/ -o /dev/null
curl -s "http://127.0.0.1:8080/?id=1%20UNION%20SELECT%20username,password%20FROM%20users" -o /dev/null
curl -s --path-as-is "http://127.0.0.1:8080/../../../../etc/passwd" -o /dev/null
for i in 1 2 3 4 5 6; do nc -z -w1 127.0.0.1 22; done
sleep 8
echo "=== fast.log ==="; sudo cat /var/log/suricata/fast.log
echo "=== alert counts by signature (eve.json) ==="; sudo grep -o '"signature":"[^"]*"' /var/log/suricata/eve.json | sort | uniq -c
echo "=== sample eve.json alert ==="; sudo grep '"event_type":"alert"' /var/log/suricata/eve.json | head -1 | cut -c1-600
kill $SRV
