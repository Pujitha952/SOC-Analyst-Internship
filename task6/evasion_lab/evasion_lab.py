"""Evasion lab: tests detection rules v1 (the 11 rules from the Mumbai project) against 9 evasion variants,
then against hardened rules v2. Uses the project's SYNTHETIC logs with the original attack removed as the benign baseline.
Usage: python3 evasion_lab.py /path/to/logs"""
import csv, re, sys, json
from datetime import datetime, timedelta
from urllib.parse import unquote
LOGS = sys.argv[1] if len(sys.argv) > 1 else "logs"
IST = "+05:30"; START = datetime.fromisoformat("2026-12-08T00:00:00"+IST)
def T(h, m, s=0): return datetime.fromisoformat(f"2026-12-08T{h:02d}:{m:02d}:{s:02d}{IST}")
def load(n):
    rows = list(csv.DictReader(open(f"{LOGS}/{n}.csv")))
    for r in rows: r["t"] = datetime.fromisoformat(r["timestamp"])
    return rows
BAD = "203.0.113.77"
def benign():
    auth, win, web, fw = map(load, ["linux_auth", "windows_events", "web_access", "firewall"])
    auth = [r for r in auth if r["src_ip"] != BAD]
    web = [r for r in web if r["src_ip"] != BAD]
    fw = [r for r in fw if r["dest_ip"] != BAD]
    win = [r for r in win if not (r["t"] >= T(10, 30) and r["t"] < T(11, 59) and r["user"] in ("esg_admin", "backup_svc") and r["detail"])]
    return dict(auth=auth, win=win, web=web, fw=fw)
def A(t, user, ip, action, cmd=""): return dict(t=t, dest_host="web01", user=user, src_ip=ip, action=action, command=cmd)
def W(t, eid, user, ip, detail): return dict(t=t, dest_host="files01", EventCode=str(eid), user=user, src_ip=ip, detail=detail)
def H(t, ip, uri, st): return dict(t=t, src_ip=ip, method="GET", uri=uri, status=str(st), bytes="200")
def F(t, src, dst, b): return dict(t=t, src_ip=src, dest_ip=dst, dest_port="443", fw_action="allow", bytes_out=str(b))
def bucket(t): return t.replace(minute=t.minute - t.minute % 5, second=0)
def grp(rows, key, thr):
    g = {}
    for r in rows: g.setdefault(key(r), []).append(r)
    return [(k, v[0]["t"]) for k, v in g.items() if len(v) >= thr]
def v1(ev):
    out = set(); a, w, h, f = ev["auth"], ev["win"], ev["web"], ev["fw"]
    fails = [r for r in a if r["action"] == "login_failed"]; ok = [r for r in a if r["action"] == "login_success"]
    for k, t in grp(fails, lambda r: (bucket(r["t"]), r["src_ip"]), 5): out.add(("R1", t, k[1]))
    for s in ok:
        if sum(x["src_ip"] == s["src_ip"] and timedelta(0) <= s["t"] - x["t"] <= timedelta(minutes=10) for x in fails) >= 5: out.add(("R2", s["t"], s["src_ip"]))
    known = {(r["user"], r["src_ip"]) for r in ok if r["t"] < START}
    for r in ok:
        if (r["user"], r["src_ip"]) not in known and not r["src_ip"].startswith("10."): out.add(("R3", r["t"], r["src_ip"]))
    for r in a:
        if r["action"] == "sudo" and any(k in r["command"] for k in ("/etc/shadow", "visudo", "usermod", "/bin/bash")): out.add(("R4", r["t"], r["src_ip"]))
    for r in w:
        if r["EventCode"] == "4732" and "Administrators" in r["detail"]: out.add(("R5", r["t"], r["dest_host"]))
        if r["EventCode"] == "4688" and any(k in r["detail"].lower() for k in ("-enc", "downloadstring", "iex", "-w hidden")): out.add(("R6", r["t"], r["src_ip"]))
        if r["EventCode"] == "4688" and "compress-archive" in r["detail"].lower(): out.add(("R11", r["t"], r["dest_host"]))
    for r in h:
        if "../" in r["uri"]: out.add(("R7", r["t"], r["src_ip"]))
    for k, t in grp([r for r in h if r["status"] == "404" and r["src_ip"] != "10.0.9.5"], lambda r: (bucket(r["t"]), r["src_ip"]), 15): out.add(("R8", t, k[1]))
    for r in f:
        if int(r["bytes_out"]) > 100_000_000 and not r["dest_ip"].startswith("10.") and r["dest_ip"] != "198.51.100.200": out.add(("R9", r["t"], r["src_ip"]))
    seen = {(r["user"], r["src_ip"]) for r in w if r["EventCode"] == "4624" and r["t"] < START}
    for r in w:
        if r["EventCode"] == "4624" and (r["user"], r["src_ip"]) not in seen: out.add(("R10", r["t"], r["src_ip"]))
    return {x for x in out if x[1] >= START}
PRIV = re.compile(r"(administrators|domain admins|enterprise admins|schema admins)", re.I)
PS = re.compile(r"(-e\s|-ec\s|-enc|-encodedcommand|downloadstring|iex|frombase64string|-w(indowstyle)?\s+hidden)", re.I)
ARCH = re.compile(r"(compress-archive|7z|7za|rar\s|tar\s|zip\s)", re.I)
def deep_unquote(u):
    for _ in range(3): u = unquote(u)
    return u
def v2(ev):
    out = {x for x in v1(ev) if x[0] in ("R3", "R4", "R10")}
    a, w, h, f = ev["auth"], ev["win"], ev["web"], ev["fw"]
    fails = [r for r in a if r["action"] == "login_failed"]; ok = [r for r in a if r["action"] == "login_success"]
    for k, t in grp(fails, lambda r: (r["t"].date(), r["src_ip"]), 10): out.add(("R1", t, k[1]))                       # daily count per source
    byuser = {}
    for r in fails: byuser.setdefault(r["user"], []).append(r)
    for u, rs in byuser.items():                                                                                  # distributed: many IPs, one user
        for r in rs:
            win_ = [x for x in rs if timedelta(0) <= x["t"] - r["t"] <= timedelta(minutes=60)]
            if len(win_) >= 8 and len({x["src_ip"] for x in win_}) >= 5: out.add(("R1", r["t"], "multi-IP:" + u)); break
    for s in ok:                                                                                                  # success after >=5 failures on SAME USER within 30 min, any IP
        if sum(x["user"] == s["user"] and timedelta(0) <= s["t"] - x["t"] <= timedelta(minutes=30) for x in fails) >= 5: out.add(("R2", s["t"], s["src_ip"]))
    for r in w:
        if r["EventCode"] in ("4732", "4728") and PRIV.search(r["detail"]): out.add(("R5", r["t"], r["dest_host"]))
        if r["EventCode"] == "4688" and PS.search(r["detail"]) and "powershell" in r["detail"].lower(): out.add(("R6", r["t"], r["src_ip"]))
        if r["EventCode"] == "4688" and ARCH.search(r["detail"]): out.add(("R11", r["t"], r["dest_host"]))
    for r in h:
        if "../" in deep_unquote(r["uri"]) or "..\\" in deep_unquote(r["uri"]): out.add(("R7", r["t"], r["src_ip"]))
    for k, t in grp([r for r in h if r["status"] == "404" and r["src_ip"] != "10.0.9.5"], lambda r: (r["t"].date(), r["src_ip"]), 25): out.add(("R8", t, k[1]))
    ext = [r for r in f if not r["dest_ip"].startswith("10.") and not (r["src_ip"] == "10.0.2.10" and r["dest_ip"] == "198.51.100.200")]   # tuple allow-list
    tot = {}
    for r in ext: tot.setdefault((r["t"].date(), r["src_ip"], r["dest_ip"]), []).append(r)
    for k, v in tot.items():
        if sum(int(x["bytes_out"]) for x in v) > 100_000_000: out.add(("R9", sorted(v, key=lambda x: x["t"])[-1]["t"], k[1]))   # cumulative per day
    for r in f:
        if r["src_ip"] == "10.0.2.10" and r["dest_ip"] == "198.51.100.200" and not (0 <= r["t"].hour < 3): out.add(("R9", r["t"], r["src_ip"]))   # backup outside window
    return {x for x in out if x[1] >= START}
def scen():
    S = {}
    S["S0 Original attack (baseline test)"] = lambda e: (
        e["auth"].extend([A(T(10, 14) + timedelta(seconds=9 * i), "svc_esg", BAD, "login_failed") for i in range(24)] + [A(T(10, 18, 2), "svc_esg", BAD, "login_success"), A(T(10, 23, 40), "svc_esg", BAD, "sudo", "/usr/bin/cat /etc/shadow")]),
        e["web"].extend([H(T(10, 2, 2 * i), BAD, f"/admin{i}", 404) for i in range(30)] + [H(T(10, 6, 11), BAD, "/download?file=../../../../etc/passwd", 200)]),
        e["win"].extend([W(T(10, 41, 12), 4624, "esg_admin", "10.0.0.10", "LogonType=10"), W(T(10, 44, 30), 4688, "esg_admin", "10.0.0.10", "powershell.exe -nop -w hidden -enc SQBFAFgA"), W(T(10, 47, 40), 4732, "esg_admin", "-", "member=backup_svc group=Administrators"), W(T(10, 55, 18), 4688, "backup_svc", "-", r"powershell.exe Compress-Archive D:\ESG_Drafts C:\Temp\q4.zip")]),
        e["fw"].append(F(T(11, 3, 27), "10.0.2.20", BAD, 850_000_000)))
    S["S1 Slow brute force (1 try / 3 min)"] = lambda e: e["auth"].extend([A(T(9, 0) + timedelta(minutes=3 * i), "svc_esg", BAD, "login_failed") for i in range(24)] + [A(T(10, 12), "svc_esg", BAD, "login_success")])
    S["S2 Distributed brute force (8 IPs x 3 tries)"] = lambda e: e["auth"].extend([A(T(10, 0) + timedelta(seconds=20 * (3 * i + j)), "svc_esg", f"203.0.113.{100 + i}", "login_failed") for i in range(8) for j in range(3)] + [A(T(10, 9), "svc_esg", "203.0.113.120", "login_success")])
    S["S3 Low-and-slow exfil (85 x 10 MB, every 3 min)"] = lambda e: e["fw"].extend([F(T(9, 0) + timedelta(minutes=3 * i), "10.0.2.20", BAD, 10_000_000) for i in range(85)])
    S["S4 Exfil to allow-listed backup IP"] = lambda e: e["fw"].append(F(T(11, 3, 27), "10.0.2.20", "198.51.100.200", 850_000_000))
    S["S5 PowerShell short flag (-e )"] = lambda e: e["win"].append(W(T(10, 44, 30), 4688, "esg_admin", "10.0.0.10", "powershell.exe -ep bypass -e SQBFAFgA"))
    S["S6 URL-encoded path traversal"] = lambda e: e["web"].append(H(T(10, 6, 11), BAD, "/download?file=%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd", 200))
    S["S7 Slow directory scan (1 req / 40 s)"] = lambda e: e["web"].extend([H(T(10, 0) + timedelta(seconds=40 * i), BAD, f"/old{i}", 404) for i in range(60)])
    S["S8 Admin via Domain Admins group"] = lambda e: e["win"].append(W(T(10, 47, 40), 4728, "esg_admin", "-", "member=backup_svc group=Domain Admins"))
    S["S9 Archive with 7-Zip"] = lambda e: e["win"].append(W(T(10, 55, 18), 4688, "backup_svc", "-", r"7z.exe a C:\Temp\q4.7z D:\ESG_Drafts"))
    return S
TARGET = {"S1":{"R1","R2"},"S2":{"R1","R2"},"S3":{"R9"},"S4":{"R9"},"S5":{"R6"},"S6":{"R7"},"S7":{"R8"},"S8":{"R5"},"S9":{"R11"}}  # rules that SHOULD catch each evasion (R3 only flags a new IP, so it does not count)
def fresh(): return {k: list(v) for k, v in benign().items()}
if __name__ == "__main__":
    base1, base2 = v1(fresh()), v2(fresh())
    print(f"Benign baseline (8 Dec, attack removed): v1 alerts={len(base1)} {sorted((r, t.strftime('%H:%M'), e) for r, t, e in base1)}; v2 alerts={len(base2)} {sorted((r, t.strftime('%H:%M'), e) for r, t, e in base2)}")
    res = []
    for name, fn in scen().items():
        e = fresh(); fn(e); n1 = v1(e) - base1; n2 = v2(e) - base2
        r1 = sorted({x[0] for x in n1}); r2 = sorted({x[0] for x in n2})
        tg = TARGET.get(name[:2]); d1 = bool(n1) if tg is None else bool(set(r1) & tg); d2 = bool(n2) if tg is None else bool(set(r2) & tg)
        res.append(dict(scenario=name, v1_detected=d1, v1_rules=r1, v2_detected=d2, v2_rules=r2))
        print(f"{name:52s} v1: {'DETECTED' if d1 else 'MISSED  '} {','.join(r1):24s} v2: {'DETECTED' if d2 else 'MISSED  '} {','.join(r2)}")
    ev = [r for r in res if not r["scenario"].startswith("S0")]
    print(f"\nEvasion variants detected: v1 {sum(r['v1_detected'] for r in ev)}/{len(ev)}   v2 {sum(r['v2_detected'] for r in ev)}/{len(ev)}")
    json.dump(res, open("evasion_results.json", "w"), indent=1)
