# SOC Simulator: Upload and Conquer

Incident write-up for the TryHackMe SOC Simulator scenario **Upload and Conquer** (Easy, Splunk), completed on 18 December 2026.

## Result

| Metric | Value |
|---|---|
| Outcome | Passed: all true positives identified |
| Alerts closed | 12 |
| Classification accuracy | 12 / 12 correct |
| True positive identification rate | 100% |
| False positive identification rate | 100% |
| Mean time to resolve | 3 minutes |
| Mean dwell time | 9 minutes |
| Points | +720 (2,345 total) |

## Summary

An external attacker compromised the web server `store.tryhatme.thm` in two parallel attacks from the `109.70.100.0/24` range:

1. **SQL injection (109.70.100.1):** an automated sqlmap campaign against `/products/view.php` and `/products/search.php`. One request extracted usernames and passwords from the `users` table. A later attempt to read credit card data was blocked.
2. **Webshell and remote code execution (109.70.100.67):** directory brute-forcing found a forgotten upload page `/_old/upload/upload-img.php`. The attacker uploaded `shell.php`, ran Linux discovery commands, and replaced a cron-executed script in `/tmp` with an exfiltration script.

Two alerts came from a legitimate customer whose product searches contained the words "selection" and "sleep", which matched keyword-based SQL injection rules.

**Impact:** user credentials likely stolen, full command execution on the web server, and a persistence mechanism for data exfiltration staged on the host. The incident needs escalation to L2/IR.

## Timeline (UTC, 17–18 December 2026)

| Time | Source | Event |
|---|---|---|
| 23:58:09 | 17.196.218.65 | Customer searches "vip selection" (false positive) |
| 23:58:28 | 109.70.100.1 | sqlmap starts: `id=1 AND 1=1` |
| 23:59:50 | 109.70.100.1 | `id=1'` returns 500: parameter is injectable |
| 00:00:58 | 109.70.100.1 | `UNION SELECT NULL,NULL,NULL--` column enumeration |
| **00:02:19** | 109.70.100.1 | **`UNION SELECT username,password FROM users--` returns 200 (34,614 bytes): credentials extracted** |
| 00:03:28 | 109.70.100.1 | `/admin/dashboard.php?user=admin'--` blocked (403) |
| 00:03:38 | 109.70.100.67 | Directory brute-forcing with `Go-http-client/1.1` (`/hidden/`, `/backup/`, `/admin/`, `/robots.txt`) |
| 00:05:06 | 109.70.100.1 | Visits `/account/login.php` |
| 00:07:19 | 109.70.100.1 | `UNION SELECT credit_card,NULL FROM orders--` blocked (403) |
| 00:07:25 | 109.70.100.67 | Finds old upload page `/_old/upload/` |
| 00:08:47 – 00:09:24 | 109.70.100.67 | Test uploads `image.png` and `test.txt` |
| **00:10:28** | 109.70.100.67 | **Uploads `shell.php` through `/_old/upload/upload-img.php`** |
| 00:10:30 – 00:10:51 | 109.70.100.67 | Webshell commands: `whoami`, `pwd`, `ls -la`, `cat /etc/passwd`, `cat /etc/crontab`, `ls -la /tmp/` |
| 00:13:17 | 17.196.218.65 | Customer searches "sleep bonnet" (false positive) |
| **00:16:59** | 109.70.100.67 | **`mv ./exf.sh /tmp/test-hat-script.sh`: exfiltration script disguised as a legitimate file** |
| 00:17:01 | 109.70.100.67 | `chmod +x /tmp/test-hat-script.sh` |
| 00:20:14 – 00:26:49 | 109.70.100.1 | sqlmap resumes: `AND SLEEP(5)`, more `UNION SELECT` probes (500) |

## Alert verdicts

| ID | Rule | Verdict | Escalate | Key evidence |
|---|---|---|---|---|
| 1042 | Possible SQL Injection | False positive | No | "vip selection" product search, mobile browser, one request |
| 1043 | Possible SQL Injection | True positive | Yes | sqlmap probe from 109.70.100.1 |
| 1044 | Possible SQL Injection | True positive | Yes | `UNION SELECT username,password FROM users`, status 200 |
| 1045 | Possible SQL Injection | True positive | Yes | `UNION SELECT credit_card FROM orders`, blocked 403 |
| 1046 | Possible SQL Injection | True positive | Yes | `' UNION SELECT 1,2,3--`, status 500 |
| 1047 | Path Traversal Attempt | True positive | Yes | `shell.php?cmd=cat /etc/passwd`: actually webshell RCE, not traversal |
| 1048 | Possible SQL Injection | False positive | No | "sleep bonnet" product search by the same customer |
| 1049 | Remote Command Execution | True positive | Yes | `chmod +x /tmp/test-hat-script.sh` after `mv ./exf.sh` |
| 1050 – 1053 | Possible SQL Injection | True positive | Yes | sqlmap still active: `SLEEP(5)` and `UNION SELECT` probes |

## How I triaged

For every web alert I answered three questions before deciding:

1. **User agent:** an attack tool (`sqlmap`, `Go-http-client`) or a real browser?
2. **Payload:** real attack syntax (`'`, `--`, `UNION SELECT`, `SLEEP(`, `?cmd=`) or a normal word that contains a keyword?
3. **Volume:** one request, or many requests with changing payloads from the same IP?

Then I read the HTTP status to judge the outcome: **200** means the request succeeded, **403** means it was blocked, **500** means the injection broke the query and failed.

## Splunk queries used

```spl
index=* | stats count by datasource, sourcetype
```

```spl
index=* client_ip="109.70.100.1"
| table _time, method, uri, status, bytes, user_agent
| sort _time
```

```spl
index=* client_ip="109.70.100.67" uri="*cmd=*"
| table _time, uri, status, bytes
| sort _time
```

```spl
index=* client_ip="17.196.218.65"
| table _time, method, uri, status, bytes, user_agent
| sort _time
```

## Indicators of compromise

| Type | Value |
|---|---|
| IP | 109.70.100.1 (sqlmap) |
| IP | 109.70.100.67 (directory brute-force, webshell) |
| User agent | `sqlmap/1.7-dev-59e8f7c (https://sqlmap.org)` |
| User agent | `Go-http-client/1.1` |
| Webshell | `/_old/uploads/shell.php` |
| Vulnerable upload page | `/_old/upload/upload-img.php` |
| Malicious script | `/tmp/test-hat-script.sh` (renamed from `exf.sh`) |
| Vulnerable page | `/products/view.php` (`id` parameter) |

## MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Reconnaissance | T1595.003 Wordlist Scanning | `Go-http-client` directory brute-force |
| Initial Access | T1190 Exploit Public-Facing Application | SQL injection, unrestricted file upload |
| Persistence | T1505.003 Web Shell | `shell.php` |
| Execution | T1059.004 Unix Shell | `?cmd=` commands |
| Discovery | T1082 / T1083 / T1087 | `whoami`, `ls`, `cat /etc/passwd` |
| Defense Evasion | T1036.005 Match Legitimate Name | `exf.sh` renamed to `test-hat-script.sh` |
| Persistence | T1053.003 Cron | script placed where a cron job runs it |
| Credential Access | T1555 / T1212 | credentials pulled from the `users` table |

## Recommended remediation

1. Escalate to L2/IR and isolate `store.tryhatme.thm`.
2. Block `109.70.100.0/24` at the firewall and WAF.
3. Preserve and remove `/_old/uploads/shell.php` and `/tmp/test-hat-script.sh`; review `/etc/crontab` and all cron jobs.
4. Disable the `/_old/` directory and the old upload page; validate file type and storage location on every upload.
5. Fix `/products/view.php` and `/products/search.php` with parameterized queries; hide database errors from users.
6. Reset all user passwords and review logins after 00:02:19.
7. Check outbound traffic from the server for data exfiltration.
8. Tune the SQL injection rules to match syntax (`UNION SELECT`, `SLEEP(`, `' OR`) instead of single words, to stop false positives on normal searches.

## Lessons learned

- **Read the payload, not the rule name.** Two "SQL injection" alerts were customers searching for products. The "Path Traversal" alert was actually remote code execution.
- **The user agent is the fastest signal.** `sqlmap` and `Go-http-client` are tools, not customers.
- **The status code tells the outcome.** 200 on `UNION SELECT username,password` is a breach; 403 and 500 are failed attempts.
- **Pivot on the IP.** One alert showed a single command; the full IP history showed the whole kill chain, from brute-force to persistence.
- **Every alert gets its own report.** The verdict can repeat, but time, payload and status change in each one.
