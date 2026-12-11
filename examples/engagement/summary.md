# IcePick assessment - engagement

- **Assessment ID:** `20261211-074445-engagement-a6f2`
- **Status:** completed
- **Started:** 2026-12-11T07:54:34+00:00  ·  **Last run:** 2026-12-11T08:01:41+00:00
- **IcePick:** v0.9.0 (Daylight)
- **Profile:** thorough  ·  **Ports:** all
- **Scope targets:** 192.168.56.104, 192.168.56.10, 192.168.56.11, 192.168.56.22

## Tooling
- nmap: v7.93

## Summary
- Hosts with results: **4**
- Open services: **115**
- Runs: **11**  ·  Confirmed: **28** / 115 observation(s)

## Findings

### [CRITICAL] Apache httpd 1.1 < 2.4.69 - 38 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:8180/tcp (http - Apache Tomcat/Coyote JSP engine 1.1) [not_verified] - 38 CVEs; worst CVE-2009-3555 (CVSS 9.8)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade Apache httpd to 2.4.69 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Needs manual verification - version-based hint only; no independent signal corroborates this CVE on the host.
- References: CVE-2009-3555, CVE-2021-39275, CVE-2021-44790, CVE-2022-22720, CVE-2022-31813, CVE-2026-28780, CVE-2022-22721, CVE-2022-28615, CVE-2021-40438, CVE-2026-93546, CVE-2025-58098, CVE-2017-9798 (+26 more)

### [CRITICAL] Apache httpd 2.2.8 < 2.4.69 - 74 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - 74 CVEs; worst CVE-2010-0425 (CVSS 10.0)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade Apache httpd to 2.4.69 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Corroborated by independent confirmed check(s): content_discovery, nuclei. These raise confidence that the service and version are real; they do not themselves prove the specific CVE is exploitable.
- References: CVE-2010-0425, CVE-2009-3555, CVE-2021-39275, CVE-2021-44790, CVE-2022-22720, CVE-2022-31813, CVE-2026-28780, CVE-2022-22721, CVE-2022-28615, CVE-2021-40438, CVE-2026-93546, CVE-2025-58098 (+62 more)

### [CRITICAL] BIND 9.4.2 < 9.11.31 - 24 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: not_verified  ·  Affected: 2
  - 192.168.56.104:53/tcp (domain - ISC BIND 9.4.2) [not_verified] - 24 CVEs; worst CVE-2008-0122 (CVSS 10.0)
  - 192.168.56.104:53/udp (domain - ISC BIND 9.4.2) [not_verified] - 24 CVEs; worst CVE-2008-0122 (CVSS 10.0)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade BIND to 9.11.31 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Needs manual verification - version-based hint only; no independent signal corroborates this CVE on the host.
- References: CVE-2008-0122, CVE-2016-1286, CVE-2021-25216, CVE-2008-4163, CVE-2012-3817, CVE-2014-8500, CVE-2015-5722, CVE-2010-0382, CVE-2009-0265, CVE-2015-5477, CVE-2016-2776, CVE-2016-2848 (+12 more)

### [CRITICAL] OpenSSH 4.7p1 < 10.6 - 62 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:22/tcp (ssh - OpenSSH 4.7p1 Debian 8ubuntu1) [confirmed] - 62 CVEs; worst CVE-2010-4478 (CVSS 9.8)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade OpenSSH to 10.6 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Corroborated by independent confirmed check(s): ssh_enum. These raise confidence that the service and version are real; they do not themselves prove the specific CVE is exploitable.
- References: CVE-2010-4478, CVE-2016-1908, CVE-2023-38408, CVE-2015-5600, CVE-2026-123158, CVE-2015-8325, CVE-2016-10012, CVE-2026-60002, CVE-2010-5107, CVE-2016-6515, CVE-2016-10708, CVE-2026-35385 (+50 more)

### [CRITICAL] PostgreSQL 8.3 < 14.23 - 55 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:5432/tcp (postgresql - PostgreSQL DB 8.3.0 - 8.3.7) [confirmed] - 55 CVEs; worst CVE-2019-10211 (CVSS 9.8)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade PostgreSQL to 14.23 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Corroborated by independent confirmed check(s): pgsql_databases, postgres_default_creds, postgres_hashes. These raise confidence that the service and version are real; they do not themselves prove the specific CVE is exploitable.
- References: CVE-2019-10211, CVE-2015-3166, CVE-2015-0244, CVE-2018-1115, CVE-2015-0241, CVE-2015-0242, CVE-2015-0243, CVE-2020-25695, CVE-2019-10127, CVE-2026-6473, CVE-2026-6475, CVE-2026-6477 (+43 more)

### [CRITICAL] ProFTPD 1.3.1 < 1.3.9b - 26 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:2121/tcp (ftp - ProFTPD 1.3.1) [not_verified] - 26 CVEs; worst CVE-2019-12815 (CVSS 9.8)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade ProFTPD to 1.3.9b or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Needs manual verification - version-based hint only; no independent signal corroborates this CVE on the host.
- References: CVE-2019-12815, CVE-2011-4130, CVE-2026-63090, CVE-2026-42167, CVE-2026-35025, CVE-2009-0542, CVE-2016-3125, CVE-2019-18217, CVE-2019-19270, CVE-2019-19271, CVE-2019-19272, CVE-2020-9272 (+14 more)

### [CRITICAL] Ruby 1.8 < 2.4.1 - 2 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:8787/tcp (drb - Ruby DRb RMI) [not_verified] - 2 CVEs; worst CVE-2017-9225 (CVSS 9.8)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade Ruby to 2.4.1 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Needs manual verification - version-based hint only; no independent signal corroborates this CVE on the host.
- References: CVE-2017-9225, CVE-2017-9229

### [CRITICAL] Samba 3 < 4.19.2 - 52 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: confirmed  ·  Affected: 2
  - 192.168.56.104:139/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - 52 CVEs; worst CVE-2004-1154 (CVSS 10.0)
  - 192.168.56.104:445/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - 52 CVEs; worst CVE-2004-1154 (CVSS 10.0)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade Samba to 4.19.2 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Corroborated by independent confirmed check(s): enum4linux, netexec_smb, smb_enum, smb_spider. These raise confidence that the service and version are real; they do not themselves prove the specific CVE is exploitable.
- References: CVE-2004-1154, CVE-2004-0882, CVE-2007-2446, CVE-2012-1182, CVE-2022-45141, CVE-2007-4572, CVE-2007-5398, CVE-2007-6015, CVE-2023-3961, CVE-2021-44142, CVE-2022-2031, CVE-2020-25717 (+40 more)

### [CRITICAL] Unauthenticated bind shell
- Category: dangerous  ·  Rule: `dangerous.bindshell`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:1524/tcp (bindshell - Metasploitable root shell) [not_verified]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Remove the listening shell; this is a backdoor/compromise indicator.

### [CRITICAL] Verified: MySQL empty root password
- Category: verified  ·  Rule: `check.mysql_empty_password`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:3306/tcp (mysql - MySQL 5.0.51a-3ubuntu5) [confirmed] - [mysql-empty-password] root account has empty password
- Command: `nmap -Pn -sT -p 3306 --script mysql-empty-password -oX - 192.168.56.104`
- Output: `[mysql-empty-password] root account has empty password`
- Remediation: Set a strong MySQL root password and restrict remote access.

### [CRITICAL] Verified: PostgreSQL default/weak credentials
- Category: verified  ·  Rule: `check.postgres_default_creds`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:5432/tcp (postgresql - PostgreSQL DB 8.3.0 - 8.3.7) [confirmed] - [pgsql-brute] postgres:p******s => Valid credentials
- Command: `nmap -Pn -sT -p 5432 --script pgsql-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
- Output: `[pgsql-brute] postgres:p******s => Valid credentials`
- Remediation: Set a strong PostgreSQL password and restrict remote access to trusted hosts.

### [CRITICAL] Verified: distcc daemon RCE
- Category: verified  ·  Rule: `check.distcc_rce`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:3632/tcp (distccd - distccd v1) [confirmed] - [distcc-cve2004-2687] VULNERABLE:
  distcc Daemon Command Execution
    State: VULNERABLE (Exploitable)
    IDs:  CVE:CVE-2004-2687
    Risk factor: High  CVSSv2: 9.3 (HIGH) (AV:N/AC:M/Au:N/C:C/I:C/A:C)
      Allows executing of arbitrary commands on systems running distccd 3.1 and
      earlier. Th
- Command: `nmap -Pn -sT -p 3632 --script distcc-cve2004-2687 -oX - 192.168.56.104`
- Output: `[distcc-cve2004-2687] VULNERABLE:
  distcc Daemon Command Execution
    State: VULNERABLE (Exploitable)
    IDs:  CVE:CVE-2004-2687
    Risk factor: High  CVSSv2: 9.3 (HIGH) (AV:N/AC:M/Au:N/C:C/I:C/A:C)
      Allows executing of arbitrary commands on systems running distccd 3.1 and
      earlier. The vulnerability is the consequence of weak service configuration.
      
    Disclosure date: 2002-02-01
    Extra information:
      
    uid=1(daemon) gid=1(daemon) groups=1(daemon)
  
    References:
      https://distcc.github.io/security.html
      https://nvd.nist.gov/vuln/detail/CVE-2004-2687`
- Remediation: Disable distccd or restrict it to trusted build hosts.

### [CRITICAL] Verified: nuclei templated web scan
- Category: verified  ·  Rule: `check.nuclei`  ·  Verification: confirmed  ·  Affected: 5
  - 192.168.56.10:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - low: weak-cipher-suites @ 192.168.56.10:5986
low: weak-cipher-suites @ 192.168.56.10:5986
  - 192.168.56.11:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - low: weak-cipher-suites @ 192.168.56.11:5986
low: weak-cipher-suites @ 192.168.56.11:5986
  - 192.168.56.22:80/tcp (http - Microsoft IIS httpd 10.0) [confirmed] - high: smb-anonymous-access @ 192.168.56.22:445
  - 192.168.56.22:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - low: weak-cipher-suites @ 192.168.56.22:5986
low: weak-cipher-suites @ 192.168.56.22:5986
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - high: CVE-2012-1823 @ http://192.168.56.104:80/index.php?-d+allow_url_include%3don+-d+auto_prepend_file%3dphp%3a//input
critical: CVE-2026-109618 @ http://192.168.56.104:80/
low: phpinfo-files @ http://192.168.56.104:80//phpinfo.php
low: apache-mod-negotiation-listing @ http://192.168.56.104:80/inde
- Command: `nuclei -u http://192.168.56.10:80/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
- Output: `low: weak-cipher-suites @ 192.168.56.10:5986
low: weak-cipher-suites @ 192.168.56.10:5986`
- Remediation: Review and remediate each reported issue.

### [CRITICAL] Verified: vsftpd 2.3.4 backdoor
- Category: verified  ·  Rule: `check.ftp_vsftpd_backdoor`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:21/tcp (ftp - vsftpd 2.3.4) [confirmed] - [ftp-vsftpd-backdoor] VULNERABLE:
  vsFTPd version 2.3.4 backdoor
    State: VULNERABLE (Exploitable)
    IDs:  CVE:CVE-2011-2523  BID:48539
      vsFTPd version 2.3.4 backdoor, this was reported on 2011-07-04.
    Disclosure date: 2011-07-03
    Exploit results:
      Shell command: id
      Result
- Command: `nmap -Pn -sT -p 21 --script ftp-vsftpd-backdoor -oX - 192.168.56.104`
- Output: `[ftp-vsftpd-backdoor] VULNERABLE:
  vsFTPd version 2.3.4 backdoor
    State: VULNERABLE (Exploitable)
    IDs:  CVE:CVE-2011-2523  BID:48539
      vsFTPd version 2.3.4 backdoor, this was reported on 2011-07-04.
    Disclosure date: 2011-07-03
    Exploit results:
      Shell command: id
      Results: uid=0(root) gid=0(root)
    References:
      https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/unix/ftp/vsftpd_234_backdoor.rb
      http://scarybeastsecurity.blogspot.com/2011/07/alert-vsftpd-download-backdoored.html
      https://cve.mitre.org/cgi-bin/cvename.cgi?name`
- Remediation: Rebuild the host; a backdoored vsftpd indicates compromise.

### [CRITICAL] distcc daemon exposed (remote code execution risk)
- Category: dangerous  ·  Rule: `dangerous.distcc`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:3632/tcp (distccd - distccd v1) [confirmed]
- Command: `nmap -Pn -sT -p 3632 --script distcc-cve2004-2687 -oX - 192.168.56.104`
- Remediation: Disable distccd or firewall it to trusted build hosts only.

### [CRITICAL] vsftpd 2.3.4 < 3.0.2 - 2 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:21/tcp (ftp - vsftpd 2.3.4) [confirmed] - 2 CVEs; worst CVE-2011-2523 (CVSS 9.8)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade vsftpd to 3.0.2 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Corroborated by independent confirmed check(s): ftp_anonymous, ftp_vsftpd_backdoor. These raise confidence that the service and version are real; they do not themselves prove the specific CVE is exploitable.
- References: CVE-2011-2523, CVE-2015-1419

### [HIGH] Cleartext remote login (telnet)
- Category: cleartext  ·  Rule: `cleartext.telnet`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:23/tcp (telnet - Linux telnetd) [not_verified]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Disable telnet; use SSH.

### [HIGH] Insecure Berkeley r-services (rexec/rlogin/rsh)
- Category: dangerous  ·  Rule: `dangerous.rservices`  ·  Verification: not_verified  ·  Affected: 3
  - 192.168.56.104:512/tcp (exec - netkit-rsh rexecd) [not_verified]
  - 192.168.56.104:513/tcp (login) [not_verified]
  - 192.168.56.104:514/tcp (shell - Netkit rshd) [not_verified]
- Command: `nmap -Pn -sT -p 512 --script rexec-brute,rlogin-brute,rsh-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
- Remediation: Disable r-services; use SSH with key auth.

### [HIGH] Java RMI registry exposed (deserialization risk)
- Category: dangerous  ·  Rule: `dangerous.rmi`  ·  Verification: partial  ·  Affected: 2
  - 192.168.56.104:1099/tcp (java-rmi - GNU Classpath grmiregistry) [confirmed]
  - 192.168.56.104:58870/tcp (java-rmi - GNU Classpath grmiregistry) [not_verified]
- Command: `nmap -Pn -sT -p 1099 --script rmi-dumpregistry -oX - 192.168.56.104`
- Remediation: Firewall RMI; disable remote class loading.

### [HIGH] MySQL 5.0.51a < 8.0.32 - 208 known vulnerabilities
- Category: cve  ·  Rule: `cve.version`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:3306/tcp (mysql - MySQL 5.0.51a-3ubuntu5) [confirmed] - 208 CVEs; worst CVE-2009-2446 (CVSS 8.5)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade MySQL to 8.0.32 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
- Note: Corroborated by independent confirmed check(s): mysql_databases, mysql_empty_password. These raise confidence that the service and version are real; they do not themselves prove the specific CVE is exploitable.
- References: CVE-2009-2446, CVE-2017-15945, CVE-2016-3440, CVE-2020-1967, CVE-2008-0226, CVE-2009-4484, CVE-2023-21980, CVE-2009-4028, CVE-2009-5026, CVE-2013-2395, CVE-2013-5860, CVE-2013-5882 (+196 more)

### [HIGH] Public exploit available for Apache httpd 2.2.8
- Category: exploit  ·  Rule: `exploit.available`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - 1 public exploit(s): Apache Tomcat mod_jk 1.2.20 - Remote Buffer Overflow (Metasploit)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Confirm the running version, then prioritise patching - a public exploit sharply lowers the effort to compromise.
- References: EDB-16798

### [HIGH] Public exploit available for MySQL 5.0.51a-3ubuntu5
- Category: exploit  ·  Rule: `exploit.available`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:3306/tcp (mysql - MySQL 5.0.51a-3ubuntu5) [confirmed] - 20 public exploit(s): MySQL 4.1.18/5.0.20 - Local/Remote Information Leakage; MySQL 4.1/5.0 - Authentication Bypass; MySQL 4.1/5.0 - Zero-Length Password Authentication Bypass; MySQL 4.x/5.0 (Linux) - User-Defined Function (UDF) Dynamic Library (2) (+16 more)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Confirm the running version, then prioritise patching - a public exploit sharply lowers the effort to compromise.
- References: EDB-1742, EDB-24250, EDB-311, EDB-1518, EDB-3274, EDB-27326, EDB-1741, EDB-4615, EDB-9085, EDB-33077, EDB-30020, EDB-29724 (+8 more)

### [HIGH] Public exploit available for NTP v3
- Category: exploit  ·  Rule: `exploit.available`  ·  Verification: not_verified  ·  Affected: 2
  - 192.168.56.10:123/udp (ntp - NTP v3) [not_verified] - 9 public exploit(s): Linux NTP query client 4.2.6p1 - Heap Overflow; Meinberg NTP Time Server ELX800/GPS M4x V5.30p - Remote Command Execution / Escalate Privileges; ntp 4.2.8p11 - Local Buffer Overflow (PoC); NTP 4.2.8p3 - Denial of Service (+5 more)
  - 192.168.56.11:123/udp (ntp - NTP v3) [not_verified] - 9 public exploit(s): Linux NTP query client 4.2.6p1 - Heap Overflow; Meinberg NTP Time Server ELX800/GPS M4x V5.30p - Remote Command Execution / Escalate Privileges; ntp 4.2.8p11 - Local Buffer Overflow (PoC); NTP 4.2.8p3 - Denial of Service (+5 more)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Confirm the running version, then prioritise patching - a public exploit sharply lowers the effort to compromise.
- References: EDB-16960, EDB-40120, EDB-44909, EDB-40840, EDB-40806, EDB-16285, EDB-39445, EDB-41764, EDB-33073

### [HIGH] Public exploit available for OpenSSH 4.7p1 Debian 8ubuntu1
- Category: exploit  ·  Rule: `exploit.available`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:22/tcp (ssh - OpenSSH 4.7p1 Debian 8ubuntu1) [confirmed] - 7 public exploit(s): OpenSSH 2.3 < 7.7 - Username Enumeration; OpenSSH 2.3 < 7.7 - Username Enumeration (PoC); OpenSSH < 6.6 SFTP - Command Execution; OpenSSH < 6.6 SFTP (x64) - Command Execution (+3 more)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Confirm the running version, then prioritise patching - a public exploit sharply lowers the effort to compromise.
- References: EDB-45233, EDB-45210, EDB-45001, EDB-45000, EDB-40963, EDB-40962, EDB-45939

### [HIGH] Public exploit available for PostgreSQL DB 8.3.0 - 8.3.7
- Category: exploit  ·  Rule: `exploit.available`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:5432/tcp (postgresql - PostgreSQL DB 8.3.0 - 8.3.7) [confirmed] - 2 public exploit(s): PostgreSQL 8.3.6 - Conversion Encoding Remote Denial of Service; PostgreSQL 8.3.6 - Low Cost Function Information Disclosure
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Confirm the running version, then prioritise patching - a public exploit sharply lowers the effort to compromise.
- References: EDB-32849, EDB-32847

### [HIGH] Public exploit available for ProFTPD 1.3.1
- Category: exploit  ·  Rule: `exploit.available`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:2121/tcp (ftp - ProFTPD 1.3.1) [not_verified] - 20 public exploit(s): ProFTPd 1.2 < 1.3.0 (Linux) - 'sreplace' Remote Buffer Overflow (Metasploit); ProFTPd 1.3.0/1.3.0a - 'mod_ctrls' exec-shield Local Overflow; ProFTPd 1.3.0/1.3.0a - 'mod_ctrls' 'support' Local Buffer Overflow (1); ProFTPd 1.3.0/1.3.0a - 'mod_ctrls' 'support' Local Buffer Overflow (2) (+16 more)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Confirm the running version, then prioritise patching - a public exploit sharply lowers the effort to compromise.
- References: EDB-16852, EDB-3730, EDB-3330, EDB-3333, EDB-2928, EDB-10044, EDB-2856, EDB-16878, EDB-16851, EDB-16921, EDB-15662, EDB-36742 (+8 more)

### [HIGH] Public exploit available for vsftpd 2.3.4
- Category: exploit  ·  Rule: `exploit.available`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:21/tcp (ftp - vsftpd 2.3.4) [confirmed] - 3 public exploit(s): vsftpd 2.3.2 - Denial of Service; vsftpd 2.3.4 - Backdoor Command Execution; vsftpd 2.3.4 - Backdoor Command Execution (Metasploit)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Confirm the running version, then prioritise patching - a public exploit sharply lowers the effort to compromise.
- References: EDB-16270, EDB-49757, EDB-17491

### [HIGH] Tomcat Host Manager exposed
- Category: web  ·  Rule: `web.exposure.adminapp`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:8180/tcp (http - Apache Tomcat/Coyote JSP engine 1.1) [not_verified] - HTTP 401 (protected)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Restrict the Host Manager app; remove default credentials.

### [HIGH] Tomcat Manager exposed
- Category: web  ·  Rule: `web.exposure.adminapp`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:8180/tcp (http - Apache Tomcat/Coyote JSP engine 1.1) [not_verified] - HTTP 401 (protected)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Restrict the Manager app; remove default credentials.

### [HIGH] Verified: Accessible MySQL databases (empty root password): information_schema, dvwa, metasploit, mysql, owasp10, tikiwiki, tikiwiki195
- Category: verified  ·  Rule: `check.mysql_databases`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:3306/tcp (mysql - MySQL 5.0.51a-3ubuntu5) [confirmed] - information_schema, dvwa, metasploit, mysql, owasp10, tikiwiki, tikiwiki195
- Command: `mysql -h 192.168.56.104 -P 3306 -u root --skip-ssl -N -e show databases;`
- Output: `information_schema, dvwa, metasploit, mysql, owasp10, tikiwiki, tikiwiki195`
- Remediation: Set a strong MySQL root password and restrict network access; review the exposed databases for sensitive data.

### [HIGH] Verified: Accessible PostgreSQL databases (default credentials): postgres
- Category: verified  ·  Rule: `check.pgsql_databases`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:5432/tcp (postgresql - PostgreSQL DB 8.3.0 - 8.3.7) [confirmed] - postgres
- Command: `psql postgresql://postgres:p******s@192.168.56.104:5432/postgres -At -c SELECT datname FROM pg_database WHERE NOT datistemplate;`
- Output: `postgres`
- Remediation: Set a strong PostgreSQL password and restrict network access; review the exposed databases for sensitive data.

### [HIGH] Verified: Anonymous SMB share(s) readable: tmp
- Category: verified  ·  Rule: `check.smb_spider`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:139/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - tmp (7 item(s))
- Command: `smbclient -L //192.168.56.11 -N`
- Output: `tmp (7 item(s))`
- Remediation: Restrict anonymous/guest access to SMB shares; require authentication and apply least-privilege share permissions.

### [HIGH] Verified: Credential reuse: north.sevenkingdoms.local\robb.stark authenticates to 3 SMB hosts
- Category: verified  ·  Rule: `check.cred_reuse`  ·  Verification: confirmed  ·  Affected: 3
  - 192.168.56.10:445/tcp (microsoft-ds) [confirmed] - 192.168.56.10, 192.168.56.11, 192.168.56.22
  - 192.168.56.11:445/tcp (microsoft-ds) [confirmed] - 192.168.56.10, 192.168.56.11, 192.168.56.22
  - 192.168.56.22:445/tcp (microsoft-ds) [confirmed] - 192.168.56.10, 192.168.56.11, 192.168.56.22
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Output: `192.168.56.10, 192.168.56.11, 192.168.56.22`
- Remediation: This credential authenticates to multiple hosts - a single compromised account grants lateral reach. Use unique per-host local accounts (LAPS) and tier administrative credentials.

### [HIGH] Verified: Java RMI remote class loading
- Category: verified  ·  Rule: `check.rmi_classloader`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:1099/tcp (java-rmi - GNU Classpath grmiregistry) [confirmed] - [rmi-vuln-classloader] VULNERABLE:
  RMI registry default configuration remote code execution vulnerability
    State: VULNERABLE
      Default configuration of RMI registry allows loading classes from remote URLs which can lead to remote code execution.
      
    References:
      https://github.c
- Command: `nmap -Pn -sT -p 1099 --script rmi-vuln-classloader -oX - 192.168.56.104`
- Output: `[rmi-vuln-classloader] VULNERABLE:
  RMI registry default configuration remote code execution vulnerability
    State: VULNERABLE
      Default configuration of RMI registry allows loading classes from remote URLs which can lead to remote code execution.
      
    References:
      https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/misc/java_rmi_server.rb`
- Remediation: Disable remote class loading on the RMI service; firewall it.

### [HIGH] Verified: Kerberoastable SPN account(s): sansa.stark, jon.snow, sql_svc
- Category: verified  ·  Rule: `check.kerberoast`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.11:88/tcp (kerberos-sec - Microsoft Windows Kerberos) [confirmed] - sansa.stark, jon.snow, sql_svc - 3 hash(es) saved to loot/hashes/krb5tgs_13100.txt (hashcat -m 13100)
- Command: `GetUserSPNs north.sevenkingdoms.local/robb.stark -dc-ip 192.168.56.11 -request`
- Output: `sansa.stark, jon.snow, sql_svc - 3 hash(es) saved to loot/hashes/krb5tgs_13100.txt (hashcat -m 13100)`
- Remediation: These service accounts have SPNs, so any authenticated user can request their service tickets and crack them offline (Kerberoasting). Use long (25+ char) managed/group-managed service account passwords, or gMSA, and remove unused SPNs.

### [HIGH] Verified: NFS exports
- Category: verified  ·  Rule: `check.nfs_exports`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:111/tcp (rpcbind - 2) [confirmed] - [nfs-showmount] / *
- Command: `nmap -Pn -sT -p 111 --script nfs-showmount,nfs-ls -oX - 192.168.56.104`
- Output: `[nfs-showmount] / *`
- Remediation: Restrict NFS exports; never export / with no_root_squash.

### [HIGH] Verified: POSTGRES password hashes captured (1): postgres
- Category: verified  ·  Rule: `check.postgres_hashes`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:5432/tcp (postgresql - PostgreSQL DB 8.3.0 - 8.3.7) [confirmed] - 1 hash(es) saved to loot/hashes/postgres_12.txt (hashcat -m 12)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Output: `1 hash(es) saved to loot/hashes/postgres_12.txt (hashcat -m 12)`
- Remediation: Rotate every PostgreSQL account password and replace the default postgres login; the pg_shadow hashes are crackable offline.

### [MEDIUM] ASP.NET trace viewer exposed
- Category: web  ·  Rule: `web.exposure.trace`  ·  Verification: partial  ·  Affected: 2
  - 192.168.56.10:80/tcp (http - Microsoft IIS httpd 10.0) [not_verified] - HTTP 403 (protected)
  - 192.168.56.22:80/tcp (http - Microsoft IIS httpd 10.0) [confirmed] - HTTP 403 (protected)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Disable tracing in production.

### [MEDIUM] Apache server-status exposed
- Category: web  ·  Rule: `web.exposure.status`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 403 (protected)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Restrict mod_status to localhost.

### [MEDIUM] Cleartext file transfer (FTP)
- Category: cleartext  ·  Rule: `cleartext.ftp`  ·  Verification: partial  ·  Affected: 2
  - 192.168.56.104:21/tcp (ftp - vsftpd 2.3.4) [confirmed]
  - 192.168.56.104:2121/tcp (ftp - ProFTPD 1.3.1) [not_verified]
- Command: `nmap -Pn -sT -p 21 --script ftp-vsftpd-backdoor -oX - 192.168.56.104`
- Remediation: Use SFTP/FTPS; disable anonymous access.

### [MEDIUM] Database service exposed (MS SQL)
- Category: exposed  ·  Rule: `exposed.mssql`  ·  Verification: not_verified  ·  Affected: 2
  - 192.168.56.22:1433/tcp (ms-sql-s - Microsoft SQL Server 2019 15.00.2000) [not_verified]
  - 192.168.56.22:49805/tcp (ms-sql-s - Microsoft SQL Server 2019 15.00.2000) [not_verified]
- Command: `nmap -Pn -sT -p 1433 --script ms-sql-ntlm-info -oX - 192.168.56.22`
- Remediation: Firewall; require auth.

### [MEDIUM] Database service exposed (MySQL)
- Category: exposed  ·  Rule: `exposed.mysql`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:3306/tcp (mysql - MySQL 5.0.51a-3ubuntu5) [confirmed]
- Command: `nmap -Pn -sT -p 3306 --script mysql-empty-password -oX - 192.168.56.104`
- Remediation: Bind to localhost or firewall; require auth.

### [MEDIUM] Database service exposed (PostgreSQL)
- Category: exposed  ·  Rule: `exposed.postgres`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:5432/tcp (postgresql - PostgreSQL DB 8.3.0 - 8.3.7) [confirmed]
- Command: `nmap -Pn -sT -p 5432 --script pgsql-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
- Remediation: Bind to localhost or firewall; require auth.

### [MEDIUM] Directory listing enabled: /dav/
- Category: web  ·  Rule: `web.exposure.dirlisting`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - listing at /dav/
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Disable automatic directory indexing (Options -Indexes / autoindex off).

### [MEDIUM] Directory listing enabled: /test/
- Category: web  ·  Rule: `web.exposure.dirlisting`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - listing at /test/
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Disable automatic directory indexing (Options -Indexes / autoindex off).

### [MEDIUM] Directory listing enabled: /webdav/
- Category: web  ·  Rule: `web.exposure.dirlisting`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:8180/tcp (http - Apache Tomcat/Coyote JSP engine 1.1) [not_verified] - listing at /webdav/
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Disable automatic directory indexing (Options -Indexes / autoindex off).

### [MEDIUM] IRC service exposed
- Category: dangerous  ·  Rule: `dangerous.irc`  ·  Verification: not_verified  ·  Affected: 2
  - 192.168.56.104:6667/tcp (irc - UnrealIRCd) [not_verified]
  - 192.168.56.104:6697/tcp (irc - UnrealIRCd) [not_verified]
- Command: `nmap -Pn -sT -p 6667 --script irc-unrealircd-backdoor -oX - 192.168.56.104`
- Remediation: Remove if unexpected; patch and restrict.

### [MEDIUM] Intentionally-vulnerable app exposed (DVWA)
- Category: web  ·  Rule: `web.exposure.vulnapp`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 302
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Remove from any exposed host.

### [MEDIUM] Intentionally-vulnerable app exposed (Mutillidae)
- Category: web  ·  Rule: `web.exposure.vulnapp`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 200
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Remove from any exposed host.

### [MEDIUM] NFS export service exposed
- Category: dangerous  ·  Rule: `dangerous.nfs`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:2049/tcp (nfs - 2-4) [not_verified]
- Command: `nmap -Pn -sT -p 2049 --script nfs-showmount,nfs-ls -oX - 192.168.56.104`
- Remediation: Restrict exports and client ranges.

### [MEDIUM] Remote desktop exposed (RDP)
- Category: exposed  ·  Rule: `exposed.rdp`  ·  Verification: confirmed  ·  Affected: 3
  - 192.168.56.10:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed]
  - 192.168.56.11:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed]
  - 192.168.56.22:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed]
- Command: `nmap -Pn -sT -p 3389 --script rdp-ntlm-info -oX - 192.168.56.10`
- Remediation: Restrict via VPN; enable NLA.

### [MEDIUM] Remote desktop exposed (VNC)
- Category: exposed  ·  Rule: `exposed.vnc`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:5900/tcp (vnc - VNC) [not_verified]
- Command: `nmap -Pn -sT -p 5900 --script realvnc-auth-bypass,vnc-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
- Remediation: Tunnel over SSH/VPN; require strong auth.

### [MEDIUM] SMB/NetBIOS file sharing exposed
- Category: exposed  ·  Rule: `exposed.smb`  ·  Verification: partial  ·  Affected: 8
  - 192.168.56.10:139/tcp (netbios-ssn - Microsoft Windows netbios-ssn) [not_verified]
  - 192.168.56.10:445/tcp (microsoft-ds) [confirmed]
  - 192.168.56.11:139/tcp (netbios-ssn - Microsoft Windows netbios-ssn) [confirmed]
  - 192.168.56.11:445/tcp (microsoft-ds) [confirmed]
  - 192.168.56.22:139/tcp (netbios-ssn - Microsoft Windows netbios-ssn) [confirmed]
  - 192.168.56.22:445/tcp (microsoft-ds) [confirmed]
  - 192.168.56.104:139/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed]
  - 192.168.56.104:445/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed]
- Command: `nmap -Pn -sT -p 139 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.10`
- Remediation: Restrict to trusted networks; disable SMBv1.

### [MEDIUM] TWiki application exposed
- Category: web  ·  Rule: `web.exposure.app`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 200
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Patch and restrict TWiki.

### [MEDIUM] Verified: Anonymous FTP access
- Category: verified  ·  Rule: `check.ftp_anonymous`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:21/tcp (ftp - vsftpd 2.3.4) [confirmed] - [ftp-anon] Anonymous FTP login allowed (FTP code 230)
- Command: `nmap -Pn -sT -p 21 --script ftp-anon -oX - 192.168.56.104`
- Output: `[ftp-anon] Anonymous FTP login allowed (FTP code 230)`
- Remediation: Disable anonymous FTP access.

### [MEDIUM] Verified: Authenticated SMB: 3 readable share(s) as north.sevenkingdoms.local\robb.stark
- Category: verified  ·  Rule: `check.smb_authed`  ·  Verification: confirmed  ·  Affected: 3
  - 192.168.56.10:445/tcp (microsoft-ds) [confirmed] - readable: CertEnroll, NETLOGON, SYSVOL
  - 192.168.56.11:445/tcp (microsoft-ds) [confirmed] - notable files: C$/dns_log.txt, NETLOGON/script.ps1, NETLOGON/secret.ps1
  - 192.168.56.22:445/tcp (microsoft-ds) [confirmed] - notable files: all/arya.txt
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Output: `readable: CertEnroll, NETLOGON, SYSVOL`
- Remediation: An authenticated user can read these shares; review them for secrets (scripts, configs, credentials) and apply least-privilege share/NTFS permissions.

### [MEDIUM] Verified: SMB enumeration (enum4linux-ng)
- Category: verified  ·  Rule: `check.enum4linux`  ·  Verification: confirmed  ·  Affected: 4
  - 192.168.56.11:139/tcp (netbios-ssn - Microsoft Windows netbios-ssn) [confirmed] - OS: Windows 10, Windows Server 2019, Windows Server 2016
users (10): Guest, arya.stark, brandon.stark, hodor, jeor.mormont, jon.snow, rickon.stark, samwell.tarly, sansa.stark, sql_svc
  - 192.168.56.11:445/tcp (microsoft-ds) [confirmed] - OS: Windows 10, Windows Server 2019, Windows Server 2016
users (10): Guest, arya.stark, brandon.stark, hodor, jeor.mormont, jon.snow, rickon.stark, samwell.tarly, sansa.stark, sql_svc
  - 192.168.56.104:139/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - OS: Linux/Unix (Samba 3.0.20-Debian)
shares: ADMIN$, IPC$, opt, print$, tmp
users (35): backup, bin, bind, daemon, dhcp, distccd, ftp, games, gnats, irc, klog, libuuid, list, lp, mail, man, msfadmin, mysql, news, nobody, postfix, postgres, proftpd, proxy, root, service, sshd, sync, sys, syslog
  - 192.168.56.104:445/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - OS: Linux/Unix (Samba 3.0.20-Debian)
shares: ADMIN$, IPC$, opt, print$, tmp
users (35): backup, bin, bind, daemon, dhcp, distccd, ftp, games, gnats, irc, klog, libuuid, list, lp, mail, man, msfadmin, mysql, news, nobody, postfix, postgres, proftpd, proxy, root, service, sshd, sync, sys, syslog
- Command: `enum4linux-ng -A -oJ /tmp/tmpa62btmv6 192.168.56.10`
- Output: `OS: Windows 10, Windows Server 2019, Windows Server 2016
users (10): Guest, arya.stark, brandon.stark, hodor, jeor.mormont, jon.snow, rickon.stark, samwell.tarly, sansa.stark, sql_svc`
- Remediation: Restrict anonymous/null SMB sessions; limit share and user enumeration to authenticated clients.

### [MEDIUM] Verified: SMB enumeration (netexec)
- Category: verified  ·  Rule: `check.netexec_smb`  ·  Verification: confirmed  ·  Affected: 5
  - 192.168.56.10:445/tcp (microsoft-ds) [confirmed] - OS: Windows 10 / Server 2019 Build 17763 x64
null authentication accepted
  - 192.168.56.11:445/tcp (microsoft-ds) [confirmed] - OS: Windows 10 / Server 2019 Build 17763 x64
null authentication accepted
  - 192.168.56.22:445/tcp (microsoft-ds) [confirmed] - OS: Windows 10 / Server 2019 Build 17763 x64
SMB signing not required
  - 192.168.56.104:139/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - OS: Unix
shares: print$, tmp, opt, IPC$, ADMIN$, -Username-, -Username-
SMB signing not required
SMBv1 enabled
null authentication accepted
  - 192.168.56.104:445/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - OS: Unix
shares: print$, tmp, opt, IPC$, ADMIN$, -Username-, -Username-
SMB signing not required
SMBv1 enabled
null authentication accepted
- Command: `nxc smb 192.168.56.10 --port 139 -u  -p  --shares --users --pass-pol`
- Output: `OS: Windows 10 / Server 2019 Build 17763 x64
null authentication accepted`
- Remediation: Restrict anonymous/null SMB access; require SMB signing and disable SMBv1.

### [MEDIUM] Verified: SMB message signing not required
- Category: verified  ·  Rule: `check.smb_signing`  ·  Verification: confirmed  ·  Affected: 2
  - 192.168.56.22:139/tcp (netbios-ssn - Microsoft Windows netbios-ssn) [confirmed] - [smb2-security-mode] 311: 
    Message signing enabled but not required
  - 192.168.56.22:445/tcp (microsoft-ds) [confirmed] - [smb2-security-mode] 311: 
    Message signing enabled but not required
- Command: `nmap -Pn -sT -p 139 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.10`
- Output: `[smb2-security-mode] 311: 
    Message signing enabled but not required`
- Remediation: Require SMB signing on all hosts (enforce it on domain controllers via Group Policy); without it, captured NTLM authentication can be relayed to take over other hosts.

### [MEDIUM] Verified: SSH weak host key / KEX / cipher algorithms
- Category: verified  ·  Rule: `check.ssh_enum`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:22/tcp (ssh - OpenSSH 4.7p1 Debian 8ubuntu1) [confirmed] - [ssh2-enum-algos] kex_algorithms: (4)
      diffie-hellman-group-exchange-sha256
      diffie-hellman-group-exchange-sha1
      diffie-hellman-group14-sha1
      diffie-hellman-group1-sha1
  server_host_key_algorithms: (2)
      ssh-rsa
      ssh-dss
  encryption_algorithms: (13)
      aes128-cbc
  
- Command: `nmap -Pn -sT -p 22 --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods -oX - 192.168.56.104`
- Output: `[ssh2-enum-algos] kex_algorithms: (4)
      diffie-hellman-group-exchange-sha256
      diffie-hellman-group-exchange-sha1
      diffie-hellman-group14-sha1
      diffie-hellman-group1-sha1
  server_host_key_algorithms: (2)
      ssh-rsa
      ssh-dss
  encryption_algorithms: (13)
      aes128-cbc
      3des-cbc
      blowfish-cbc
      cast128-cbc
      arcfour128
      arcfour256
      arcfour
      aes192-cbc
      aes256-cbc
      rijndael-cbc@lysator.liu.se
      aes128-ctr
      aes192-ctr
      aes256-ctr
  mac_algorithms: (7)
      hmac-md5
      hmac-sha1
      umac-64@openssh.com
    `
- Remediation: Disable the deprecated SSH KEX/host-key/cipher/MAC algorithms the server still offers (CBC, 3DES, group1-sha1, ssh-dss, arcfour, MD5/SHA1-96 MACs).

### [MEDIUM] Verified: TLS configuration (sslscan)
- Category: verified  ·  Rule: `check.sslscan`  ·  Verification: confirmed  ·  Affected: 10
  - 192.168.56.10:636/tcp (ldap - Microsoft Windows Active Directory LDAP) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.10:3269/tcp (ldap - Microsoft Windows Active Directory LDAP) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.10:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.10:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.11:636/tcp (ldap - Microsoft Windows Active Directory LDAP) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.11:3269/tcp (ldap - Microsoft Windows Active Directory LDAP) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.11:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.11:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.22:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
  - 192.168.56.22:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - TLSv1.0   enabled
TLSv1.1   enabled
- Command: `sslscan --no-colour 192.168.56.10:636`
- Output: `TLSv1.0   enabled
TLSv1.1   enabled`
- Remediation: Disable weak TLS protocols/ciphers; fix certificate issues.

### [MEDIUM] Verified: content discovery under http://192.168.56.104/phpMyAdmin/
- Category: verified  ·  Rule: `check.content_discovery`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - 200 http://192.168.56.104/phpMyAdmin/phpinfo.php
200 http://192.168.56.104/phpMyAdmin/phpinfo
- Command: `feroxbuster -u http://192.168.56.10:80/ -w /tmp/tmp4p3dnbzg.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
- Output: `200 http://192.168.56.104/phpinfo.php
200 http://192.168.56.104/phpinfo`
- Remediation: Remove exposed files/paths from the web root or require authentication.

### [MEDIUM] WebDAV path exposed
- Category: web  ·  Rule: `web.exposure.webdav`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 200
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Disable WebDAV or require authentication.

### [MEDIUM] WebDAV path exposed
- Category: web  ·  Rule: `web.exposure.webdav`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:8180/tcp (http - Apache Tomcat/Coyote JSP engine 1.1) [not_verified] - HTTP 200
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Disable WebDAV or require authentication.

### [MEDIUM] X11 service exposed
- Category: dangerous  ·  Rule: `dangerous.x11`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:6000/tcp (X11) [not_verified]
- Command: `nmap -Pn -sT -p 6000 --script x11-access -oX - 192.168.56.104`
- Remediation: Restrict X11 to localhost; use SSH X-forwarding.

### [MEDIUM] phpMyAdmin interface exposed
- Category: web  ·  Rule: `web.exposure.adminapp`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 200
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Restrict access and require strong auth.

### [MEDIUM] phpinfo() page exposed
- Category: web  ·  Rule: `web.exposure.phpinfo`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 200
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Remove phpinfo pages from production.

### [LOW] Cleartext web service (HTTP)
- Category: cleartext  ·  Rule: `cleartext.http`  ·  Verification: partial  ·  Affected: 10
  - 192.168.56.10:80/tcp (http - Microsoft IIS httpd 10.0) [not_verified]
  - 192.168.56.10:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified]
  - 192.168.56.10:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified]
  - 192.168.56.11:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified]
  - 192.168.56.11:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified]
  - 192.168.56.22:80/tcp (http - Microsoft IIS httpd 10.0) [confirmed]
  - 192.168.56.22:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified]
  - 192.168.56.22:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified]
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed]
  - 192.168.56.104:8180/tcp (http - Apache Tomcat/Coyote JSP engine 1.1) [not_verified]
- Command: `searchsploit --json Microsoft IIS httpd 10.0`
- Remediation: Serve over HTTPS and redirect HTTP; enable HSTS.

### [LOW] HTTP TRACE/TRACK enabled (cross-site tracing)
- Category: web  ·  Rule: `web.method.trace`  ·  Verification: partial  ·  Affected: 2
  - 192.168.56.10:80/tcp (http - Microsoft IIS httpd 10.0) [not_verified] - TRACE
  - 192.168.56.22:80/tcp (http - Microsoft IIS httpd 10.0) [confirmed] - TRACE
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Disable TRACE/TRACK.

### [LOW] Legacy/end-of-life software: Apache httpd 2.2.8
- Category: legacy  ·  Rule: `legacy.eol`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade Apache httpd to a supported release (>= 2.4).

### [LOW] Legacy/end-of-life software: ISC BIND 9.4.2
- Category: legacy  ·  Rule: `legacy.eol`  ·  Verification: not_verified  ·  Affected: 2
  - 192.168.56.104:53/tcp (domain - ISC BIND 9.4.2) [not_verified]
  - 192.168.56.104:53/udp (domain - ISC BIND 9.4.2) [not_verified]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade ISC BIND to a supported release (>= 9.16).

### [LOW] Legacy/end-of-life software: MySQL 5.0.51a-3ubuntu5
- Category: legacy  ·  Rule: `legacy.eol`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:3306/tcp (mysql - MySQL 5.0.51a-3ubuntu5) [confirmed]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade MySQL to a supported release (>= 5.6).

### [LOW] Legacy/end-of-life software: OpenSSH 4.7p1 Debian 8ubuntu1
- Category: legacy  ·  Rule: `legacy.eol`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:22/tcp (ssh - OpenSSH 4.7p1 Debian 8ubuntu1) [confirmed]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade OpenSSH to a supported release (>= 8.0).

### [LOW] Legacy/end-of-life software: PostgreSQL DB 8.3.0 - 8.3.7
- Category: legacy  ·  Rule: `legacy.eol`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:5432/tcp (postgresql - PostgreSQL DB 8.3.0 - 8.3.7) [confirmed]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade PostgreSQL DB to a supported release (>= 10.0).

### [LOW] Legacy/end-of-life software: vsftpd 2.3.4
- Category: legacy  ·  Rule: `legacy.eol`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:21/tcp (ftp - vsftpd 2.3.4) [confirmed]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Upgrade vsftpd to a supported release (>= 3.0).

### [LOW] Mail transfer without implicit TLS (SMTP)
- Category: cleartext  ·  Rule: `cleartext.smtp`  ·  Verification: not_verified  ·  Affected: 1
  - 192.168.56.104:25/tcp (smtp - Postfix smtpd) [not_verified]
- Command: `nmap -Pn -sT -p 25 --script smtp-enum-users -oX - 192.168.56.104`
- Remediation: Enforce STARTTLS.

### [LOW] Missing security response headers
- Category: web  ·  Rule: `web.headers.missing`  ·  Verification: partial  ·  Affected: 13
  - 192.168.56.10:80/tcp (http - Microsoft IIS httpd 10.0) [not_verified] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.10:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.10:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - missing: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.10:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.11:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.11:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - missing: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.11:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.22:80/tcp (http - Microsoft IIS httpd 10.0) [confirmed] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.22:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.22:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - missing: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.22:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  - 192.168.56.104:8180/tcp (http - Apache Tomcat/Coyote JSP engine 1.1) [not_verified] - missing: CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Set the standard security headers (CSP, X-Frame-Options, X-Content-Type-Options, HSTS over TLS, etc.).

### [LOW] Notable path accessible: /.htaccess
- Category: web  ·  Rule: `web.exposure.path`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 403 (protected)
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Review whether this path should be publicly reachable.

### [LOW] Notable path accessible: /test/
- Category: web  ·  Rule: `web.exposure.path`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - HTTP 200
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Review whether this path should be publicly reachable.

### [LOW] RPC portmapper exposed
- Category: dangerous  ·  Rule: `dangerous.rpcbind`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:111/tcp (rpcbind - 2) [confirmed]
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Firewall port 111 to trusted hosts.

### [LOW] Verified: Authenticated AD enumeration (SEVENKINGDOMS): 15 accounts, 3 privileged
- Category: verified  ·  Rule: `check.ad_authed_enum`  ·  Verification: confirmed  ·  Affected: 2
  - 192.168.56.10:445/tcp (microsoft-ds) [confirmed] - admins: Administrator, cersei.lannister, robert.baratheon
  - 192.168.56.11:445/tcp (microsoft-ds) [confirmed] - admins: Administrator, eddard.stark
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Output: `admins: Administrator, cersei.lannister, robert.baratheon`
- Remediation: Authenticated domain users can enumerate all accounts, groups and privileged-group membership (inherent to AD). Treat the enumerated admins as high-value targets, enforce least-privilege group membership, and tier administrative accounts.

### [LOW] Verified: Kerberos accounts discovered in SEVENKINGDOMS.LOCAL (4)
- Category: verified  ·  Rule: `check.kerberos_userenum`  ·  Verification: confirmed  ·  Affected: 2
  - 192.168.56.10:88/tcp (kerberos-sec - Microsoft Windows Kerberos) [confirmed] - administrator, guest, krbtgt, vagrant
  - 192.168.56.11:88/tcp (kerberos-sec - Microsoft Windows Kerberos) [confirmed] - administrator, guest, krbtgt, sql_svc, vagrant
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Output: `administrator, guest, krbtgt, vagrant`
- Remediation: Kerberos username enumeration is largely inherent to the protocol; treat the enumerated accounts as known to attackers, enforce strong/unique passwords, remove stale accounts, and monitor for AS-REQ enumeration bursts (event 4768/4771).

### [LOW] Verified: RDP NTLM identity disclosure
- Category: verified  ·  Rule: `check.rdp_ntlm_info`  ·  Verification: confirmed  ·  Affected: 3
  - 192.168.56.10:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - [rdp-ntlm-info] Target_Name: SEVENKINGDOMS
  NetBIOS_Domain_Name: SEVENKINGDOMS
  NetBIOS_Computer_Name: KINGSLANDING
  DNS_Domain_Name: sevenkingdoms.local
  DNS_Computer_Name: kingslanding.sevenkingdoms.local
  DNS_Tree_Name: sevenkingdoms.local
  Product_Version: 10.0.17763
  System_Time: 2026-12
  - 192.168.56.11:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - [rdp-ntlm-info] Target_Name: NORTH
  NetBIOS_Domain_Name: NORTH
  NetBIOS_Computer_Name: WINTERFELL
  DNS_Domain_Name: north.sevenkingdoms.local
  DNS_Computer_Name: winterfell.north.sevenkingdoms.local
  DNS_Tree_Name: sevenkingdoms.local
  Product_Version: 10.0.17763
  System_Time: 2026-12-11T07:5
  - 192.168.56.22:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - [rdp-ntlm-info] Target_Name: NORTH
  NetBIOS_Domain_Name: NORTH
  NetBIOS_Computer_Name: CASTELBLACK
  DNS_Domain_Name: north.sevenkingdoms.local
  DNS_Computer_Name: castelblack.north.sevenkingdoms.local
  DNS_Tree_Name: sevenkingdoms.local
  Product_Version: 10.0.17763
  System_Time: 2026-12-11T07
- Command: `nmap -Pn -sT -p 3389 --script rdp-ntlm-info -oX - 192.168.56.10`
- Output: `[rdp-ntlm-info] Target_Name: SEVENKINGDOMS
  NetBIOS_Domain_Name: SEVENKINGDOMS
  NetBIOS_Computer_Name: KINGSLANDING
  DNS_Domain_Name: sevenkingdoms.local
  DNS_Computer_Name: kingslanding.sevenkingdoms.local
  DNS_Tree_Name: sevenkingdoms.local
  Product_Version: 10.0.17763
  System_Time: 2026-12-11T07:55:17+00:00`
- Remediation: The RDP service discloses the AD domain, computer name and OS build via unauthenticated NTLM negotiation - largely inherent to the protocol. Restrict RDP exposure to trusted networks (VPN) and keep NLA enabled.

### [LOW] Verified: RPC service enumeration (portmapper)
- Category: verified  ·  Rule: `check.rpc_enum`  ·  Verification: confirmed  ·  Affected: 1
  - 192.168.56.104:111/tcp (rpcbind - 2) [confirmed] - [rpcinfo] program version    port/proto  service
  100000  2            111/tcp   rpcbind
  100000  2            111/udp   rpcbind
  100003  2,3,4       2049/tcp   nfs
  100003  2,3,4       2049/udp   nfs
  100005  1,2,3      40291/udp   mountd
  100005  1,2,3      43475/tcp   mountd
  100021  1,3,4
- Command: `nmap -Pn -sT -p 111 --script rpcinfo -oX - 192.168.56.104`
- Output: `[rpcinfo] program version    port/proto  service
  100000  2            111/tcp   rpcbind
  100000  2            111/udp   rpcbind
  100003  2,3,4       2049/tcp   nfs
  100003  2,3,4       2049/udp   nfs
  100005  1,2,3      40291/udp   mountd
  100005  1,2,3      43475/tcp   mountd
  100021  1,3,4      57741/tcp   nlockmgr
  100021  1,3,4      59404/udp   nlockmgr
  100024  1          38021/tcp   status
  100024  1          53616/udp   status`
- Remediation: The RPC portmapper (rpcbind/111) exposes the registered RPC services and their dynamically-assigned ports. Firewall port 111 and the RPC services (NFS, mountd, nlockmgr, …) to trusted hosts and disable any that are unused.

### [LOW] Verified: SMB OS / shares
- Category: verified  ·  Rule: `check.smb_enum`  ·  Verification: confirmed  ·  Affected: 2
  - 192.168.56.104:139/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - [smb-enum-shares] account_used: <blank>
  \\192.168.56.104\ADMIN$: 
    Type: STYPE_IPC
    Comment: IPC Service (metasploitable server (Samba 3.0.20-Debian))
    Users: 1
    Max Users: <unlimited>
    Path: C:\tmp
    Anonymous access: <none>
  \\192.168.56.104\IPC$: 
    Type: STYPE_IPC
    Comme
  - 192.168.56.104:445/tcp (netbios-ssn - Samba smbd 3.X - 4.X) [confirmed] - [smb-os-discovery] OS: Unix (Samba 3.0.20-Debian)
  Computer name: metasploitable
  NetBIOS computer name: 
  Domain name: localdomain
  FQDN: metasploitable.localdomain
  System time: 2026-12-11T02:57:12-05:00
[smb-enum-shares] account_used: <blank>
  \\192.168.56.104\ADMIN$: 
    Type: STYPE_IPC
 
- Command: `nmap -Pn -sT -p 139 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.10`
- Output: `[smb-enum-shares] account_used: <blank>
  \\192.168.56.104\ADMIN$: 
    Type: STYPE_IPC
    Comment: IPC Service (metasploitable server (Samba 3.0.20-Debian))
    Users: 1
    Max Users: <unlimited>
    Path: C:\tmp
    Anonymous access: <none>
  \\192.168.56.104\IPC$: 
    Type: STYPE_IPC
    Comment: IPC Service (metasploitable server (Samba 3.0.20-Debian))
    Users: 1
    Max Users: <unlimited>
    Path: C:\tmp
    Anonymous access: READ/WRITE
  \\192.168.56.104\opt: 
    Type: STYPE_DISKTREE
    Comment: 
    Users: 1
    Max Users: <unlimited>
    Path: C:\tmp
    Anonymous access: <none`
- Remediation: Restrict anonymous SMB access; confirm shares are intended.

### [LOW] Verified: TLS configuration (native)
- Category: verified  ·  Rule: `check.tls_native`  ·  Verification: confirmed  ·  Affected: 10
  - 192.168.56.10:636/tcp (ldap - Microsoft Windows Active Directory LDAP) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - untrusted certificate (unknown issuer)
  - 192.168.56.10:3269/tcp (ldap - Microsoft Windows Active Directory LDAP) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - untrusted certificate (unknown issuer)
  - 192.168.56.10:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - self-signed certificate
  - 192.168.56.10:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - self-signed certificate
  - 192.168.56.11:636/tcp (ldap - Microsoft Windows Active Directory LDAP) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - untrusted certificate (unknown issuer)
  - 192.168.56.11:3269/tcp (ldap - Microsoft Windows Active Directory LDAP) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - untrusted certificate (unknown issuer)
  - 192.168.56.11:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - self-signed certificate
  - 192.168.56.11:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - self-signed certificate
  - 192.168.56.22:3389/tcp (ms-wbt-server - Microsoft Terminal Services) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - self-signed certificate
  - 192.168.56.22:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - self-signed certificate
- Command: `(native-tls) 192.168.56.10:636`
- Output: `TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 - untrusted certificate (unknown issuer)`
- Remediation: Renew/replace the certificate and disable deprecated TLS protocols (TLS 1.1 and older); use sslscan for a full cipher audit.

### [LOW] Web server / technology version disclosed
- Category: web  ·  Rule: `web.disclosure.version`  ·  Verification: partial  ·  Affected: 13
  - 192.168.56.10:80/tcp (http - Microsoft IIS httpd 10.0) [not_verified] - Microsoft-IIS/10.0 ASP.NET
  - 192.168.56.10:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - Microsoft-HTTPAPI/2.0
  - 192.168.56.10:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - Microsoft-HTTPAPI/2.0
  - 192.168.56.10:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - Microsoft-HTTPAPI/2.0
  - 192.168.56.11:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - Microsoft-HTTPAPI/2.0
  - 192.168.56.11:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - Microsoft-HTTPAPI/2.0
  - 192.168.56.11:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - Microsoft-HTTPAPI/2.0
  - 192.168.56.22:80/tcp (http - Microsoft IIS httpd 10.0) [confirmed] - Microsoft-IIS/10.0 ASP.NET
  - 192.168.56.22:5985/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - Microsoft-HTTPAPI/2.0
  - 192.168.56.22:5986/tcp (https - Microsoft HTTPAPI httpd 2.0) [confirmed] - Microsoft-HTTPAPI/2.0
  - 192.168.56.22:47001/tcp (http - Microsoft HTTPAPI httpd 2.0) [not_verified] - Microsoft-HTTPAPI/2.0
  - 192.168.56.104:80/tcp (http - Apache httpd 2.2.8) [confirmed] - Apache/2.2.8 (Ubuntu) DAV/2 PHP/5.2.4-2ubuntu5.10
  - 192.168.56.104:8180/tcp (http - Apache Tomcat/Coyote JSP engine 1.1) [not_verified] - Apache-Coyote/1.1
- Command: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
- Remediation: Suppress version banners (ServerTokens Prod, remove X-Powered-By).

## Identity (Active Directory)
- **north.sevenkingdoms.local** - forest root `sevenkingdoms.local`; functional level 2016 or later; DC(s): winterfell.north.sevenkingdoms.local
- **sevenkingdoms.local** - forest root `sevenkingdoms.local`; functional level 2016 or later; DC(s): kingslanding.sevenkingdoms.local
- **workgroup**

### Windows hosts (3)

| Host | NetBIOS | Domain | OS | Source |
|---|---|---|---|---|
| castelblack.north.sevenkingdoms.local | CASTELBLACK | north.sevenkingdoms.local | Windows build 10.0.17763 | rdp_ntlm_info |
| kingslanding.sevenkingdoms.local | KINGSLANDING | sevenkingdoms.local | Windows build 10.0.17763 | rdp_ntlm_info |
| winterfell.north.sevenkingdoms.local | WINTERFELL | north.sevenkingdoms.local | Windows build 10.0.17763 | rdp_ntlm_info |

### Discovered accounts (66)

| Account | Domain | RID | Flags | Source |
|---|---|---|---|---|
| administrator | north.sevenkingdoms.local | 0x1f4 | admin | ad_authed_enum, kerberos_userenum |
| arya.stark | north.sevenkingdoms.local | 1110 | - | ad_authed_enum, enum4linux |
| brandon.stark | north.sevenkingdoms.local | 1115 | - | ad_authed_enum, enum4linux |
| catelyn.stark | north.sevenkingdoms.local | 0x458 | - | ad_authed_enum |
| eddard.stark | north.sevenkingdoms.local | 0x457 | admin | ad_authed_enum |
| guest | north.sevenkingdoms.local | 501 | disabled | ad_authed_enum, enum4linux, kerberos_userenum |
| hodor | north.sevenkingdoms.local | 1117 | - | ad_authed_enum, enum4linux |
| jeor.mormont | north.sevenkingdoms.local | 1120 | - | ad_authed_enum, enum4linux |
| jon.snow | north.sevenkingdoms.local | 1118 | kerberoastable | ad_authed_enum, enum4linux, kerberoast |
| krbtgt | north.sevenkingdoms.local | 0x1f6 | disabled | ad_authed_enum, kerberos_userenum |
| rickon.stark | north.sevenkingdoms.local | 1116 | - | ad_authed_enum, enum4linux |
| robb.stark | north.sevenkingdoms.local | 0x459 | - | ad_authed_enum |
| samwell.tarly | north.sevenkingdoms.local | 1119 | - | ad_authed_enum, enum4linux |
| sansa.stark | north.sevenkingdoms.local | 1114 | kerberoastable | ad_authed_enum, enum4linux, kerberoast |
| sql_svc | north.sevenkingdoms.local | 1121 | kerberoastable | ad_authed_enum, enum4linux, kerberoast, kerberos_userenum |
| vagrant | north.sevenkingdoms.local | 0x3e8 | - | ad_authed_enum, kerberos_userenum |
| administrator | sevenkingdoms.local | 0x1f4 | admin | ad_authed_enum, kerberos_userenum |
| cersei.lannister | sevenkingdoms.local | 0x45a | admin | ad_authed_enum |
| guest | sevenkingdoms.local | 0x1f5 | disabled | ad_authed_enum, kerberos_userenum |
| jaime.lannister | sevenkingdoms.local | 0x459 | - | ad_authed_enum |
| joffrey.baratheon | sevenkingdoms.local | 0x45d | - | ad_authed_enum |
| krbtgt | sevenkingdoms.local | 0x1f6 | disabled | ad_authed_enum, kerberos_userenum |
| lord.varys | sevenkingdoms.local | 0x461 | - | ad_authed_enum |
| maester.pycelle | sevenkingdoms.local | 0x462 | - | ad_authed_enum |
| petyer.baelish | sevenkingdoms.local | 0x460 | - | ad_authed_enum |
| renly.baratheon | sevenkingdoms.local | 0x45e | - | ad_authed_enum |
| robert.baratheon | sevenkingdoms.local | 0x45c | admin | ad_authed_enum |
| stannis.baratheon | sevenkingdoms.local | 0x45f | - | ad_authed_enum |
| tyron.lannister | sevenkingdoms.local | 0x45b | - | ad_authed_enum |
| tywin.lannister | sevenkingdoms.local | 0x458 | - | ad_authed_enum |
| vagrant | sevenkingdoms.local | 0x3e8 | - | ad_authed_enum, kerberos_userenum |
| backup | workgroup | 1068 | - | enum4linux |
| bin | workgroup | 1004 | - | enum4linux |
| bind | workgroup | 1210 | - | enum4linux |
| daemon | workgroup | 1002 | - | enum4linux |
| dhcp | workgroup | 1202 | - | enum4linux |
| distccd | workgroup | 1222 | - | enum4linux |
| ftp | workgroup | 1214 | - | enum4linux |
| games | workgroup | 1010 | - | enum4linux |
| gnats | workgroup | 1082 | - | enum4linux |
| irc | workgroup | 1078 | - | enum4linux |
| klog | workgroup | 1206 | - | enum4linux |
| libuuid | workgroup | 1200 | - | enum4linux |
| list | workgroup | 1076 | - | enum4linux |
| lp | workgroup | 1014 | - | enum4linux |
| mail | workgroup | 1016 | - | enum4linux |
| man | workgroup | 1012 | - | enum4linux |
| msfadmin | workgroup | 3000 | - | enum4linux |
| mysql | workgroup | 1218 | - | enum4linux |
| news | workgroup | 1018 | - | enum4linux |
| nobody | workgroup | 501 | - | enum4linux |
| postfix | workgroup | 1212 | - | enum4linux |
| postgres | workgroup | 1216 | - | enum4linux |
| proftpd | workgroup | 1226 | - | enum4linux |
| proxy | workgroup | 1026 | - | enum4linux |
| root | workgroup | 1000 | - | enum4linux |
| service | workgroup | 3004 | - | enum4linux |
| sshd | workgroup | 1208 | - | enum4linux |
| sync | workgroup | 1008 | - | enum4linux |
| sys | workgroup | 1006 | - | enum4linux |
| syslog | workgroup | 1204 | - | enum4linux |
| telnetd | workgroup | 1224 | - | enum4linux |
| tomcat55 | workgroup | 1220 | - | enum4linux |
| user | workgroup | 3002 | - | enum4linux |
| uucp | workgroup | 1020 | - | enum4linux |
| www-data | workgroup | 1066 | - | enum4linux |

## Services

### 192.168.56.10

| Port | Service | Product | Version | Verification |
|---|---|---|---|---|
| 53/tcp | domain | Simple DNS Plus |  | not_verified |
| 53/udp | domain |  |  | not_verified |
| 80/tcp | http | Microsoft IIS httpd | 10.0 | not_verified |
| 88/tcp | kerberos-sec | Microsoft Windows Kerberos |  | confirmed |
| 123/udp | ntp | NTP | v3 | not_verified |
| 135/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 137/udp | netbios-ns | Microsoft Windows netbios-ns |  | not_verified |
| 139/tcp | netbios-ssn | Microsoft Windows netbios-ssn |  | not_verified |
| 389/tcp | ldap | Microsoft Windows Active Directory LDAP |  | not_verified |
| 445/tcp | microsoft-ds |  |  | confirmed |
| 464/tcp | kpasswd5 |  |  | not_verified |
| 593/tcp | ncacn_http | Microsoft Windows RPC over HTTP | 1.0 | not_verified |
| 636/tcp | ldap | Microsoft Windows Active Directory LDAP |  | confirmed |
| 3268/tcp | ldap | Microsoft Windows Active Directory LDAP |  | not_verified |
| 3269/tcp | ldap | Microsoft Windows Active Directory LDAP |  | confirmed |
| 3389/tcp | ms-wbt-server | Microsoft Terminal Services |  | confirmed |
| 5985/tcp | http | Microsoft HTTPAPI httpd | 2.0 | not_verified |
| 5986/tcp | https | Microsoft HTTPAPI httpd | 2.0 | confirmed |
| 9389/tcp | mc-nmf | .NET Message Framing |  | not_verified |
| 47001/tcp | http | Microsoft HTTPAPI httpd | 2.0 | not_verified |
| 49664/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49665/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49666/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49668/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49669/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49674/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49695/tcp | ncacn_http | Microsoft Windows RPC over HTTP | 1.0 | not_verified |
| 49696/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49698/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49701/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49711/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49729/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49779/tcp | msrpc | Microsoft Windows RPC |  | not_verified |

### 192.168.56.11

| Port | Service | Product | Version | Verification |
|---|---|---|---|---|
| 53/tcp | domain | Simple DNS Plus |  | not_verified |
| 53/udp | domain |  |  | not_verified |
| 88/tcp | kerberos-sec | Microsoft Windows Kerberos |  | confirmed |
| 123/udp | ntp | NTP | v3 | not_verified |
| 135/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 137/udp | netbios-ns | Microsoft Windows netbios-ns |  | not_verified |
| 139/tcp | netbios-ssn | Microsoft Windows netbios-ssn |  | confirmed |
| 389/tcp | ldap | Microsoft Windows Active Directory LDAP |  | not_verified |
| 445/tcp | microsoft-ds |  |  | confirmed |
| 464/tcp | kpasswd5 |  |  | not_verified |
| 593/tcp | ncacn_http | Microsoft Windows RPC over HTTP | 1.0 | not_verified |
| 636/tcp | ldap | Microsoft Windows Active Directory LDAP |  | confirmed |
| 3268/tcp | ldap | Microsoft Windows Active Directory LDAP |  | not_verified |
| 3269/tcp | ldap | Microsoft Windows Active Directory LDAP |  | confirmed |
| 3389/tcp | ms-wbt-server | Microsoft Terminal Services |  | confirmed |
| 5985/tcp | http | Microsoft HTTPAPI httpd | 2.0 | not_verified |
| 5986/tcp | https | Microsoft HTTPAPI httpd | 2.0 | confirmed |
| 9389/tcp | mc-nmf | .NET Message Framing |  | not_verified |
| 47001/tcp | http | Microsoft HTTPAPI httpd | 2.0 | not_verified |
| 49664/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49665/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49666/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49668/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49673/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49696/tcp | ncacn_http | Microsoft Windows RPC over HTTP | 1.0 | not_verified |
| 49697/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49703/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49707/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49758/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 50198/tcp | msrpc | Microsoft Windows RPC |  | not_verified |

### 192.168.56.22

| Port | Service | Product | Version | Verification |
|---|---|---|---|---|
| 80/tcp | http | Microsoft IIS httpd | 10.0 | confirmed |
| 135/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 137/udp | netbios-ns | Microsoft Windows netbios-ns |  | not_verified |
| 139/tcp | netbios-ssn | Microsoft Windows netbios-ssn |  | confirmed |
| 445/tcp | microsoft-ds |  |  | confirmed |
| 1433/tcp | ms-sql-s | Microsoft SQL Server 2019 | 15.00.2000 | not_verified |
| 3389/tcp | ms-wbt-server | Microsoft Terminal Services |  | confirmed |
| 5985/tcp | http | Microsoft HTTPAPI httpd | 2.0 | not_verified |
| 5986/tcp | https | Microsoft HTTPAPI httpd | 2.0 | confirmed |
| 47001/tcp | http | Microsoft HTTPAPI httpd | 2.0 | not_verified |
| 49664/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49665/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49666/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49667/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49668/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49669/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49670/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 49805/tcp | ms-sql-s | Microsoft SQL Server 2019 | 15.00.2000 | not_verified |
| 55088/tcp | msrpc | Microsoft Windows RPC |  | not_verified |
| 55116/tcp | msrpc | Microsoft Windows RPC |  | not_verified |

### 192.168.56.104

| Port | Service | Product | Version | Verification |
|---|---|---|---|---|
| 21/tcp | ftp | vsftpd | 2.3.4 | confirmed |
| 22/tcp | ssh | OpenSSH | 4.7p1 Debian 8ubuntu1 | confirmed |
| 23/tcp | telnet | Linux telnetd |  | not_verified |
| 25/tcp | smtp | Postfix smtpd |  | not_verified |
| 53/tcp | domain | ISC BIND | 9.4.2 | not_verified |
| 53/udp | domain | ISC BIND | 9.4.2 | not_verified |
| 80/tcp | http | Apache httpd | 2.2.8 | confirmed |
| 111/tcp | rpcbind |  | 2 | confirmed |
| 137/udp | netbios-ns | Samba nmbd netbios-ns |  | not_verified |
| 139/tcp | netbios-ssn | Samba smbd | 3.X - 4.X | confirmed |
| 445/tcp | netbios-ssn | Samba smbd | 3.X - 4.X | confirmed |
| 512/tcp | exec | netkit-rsh rexecd |  | not_verified |
| 513/tcp | login |  |  | not_verified |
| 514/tcp | shell | Netkit rshd |  | not_verified |
| 1099/tcp | java-rmi | GNU Classpath grmiregistry |  | confirmed |
| 1524/tcp | bindshell | Metasploitable root shell |  | not_verified |
| 2049/tcp | nfs |  | 2-4 | not_verified |
| 2121/tcp | ftp | ProFTPD | 1.3.1 | not_verified |
| 3306/tcp | mysql | MySQL | 5.0.51a-3ubuntu5 | confirmed |
| 3632/tcp | distccd | distccd | v1 | confirmed |
| 5432/tcp | postgresql | PostgreSQL DB | 8.3.0 - 8.3.7 | confirmed |
| 5900/tcp | vnc | VNC |  | not_verified |
| 6000/tcp | X11 |  |  | not_verified |
| 6667/tcp | irc | UnrealIRCd |  | not_verified |
| 6697/tcp | irc | UnrealIRCd |  | not_verified |
| 8009/tcp | ajp13 | Apache Jserv |  | not_verified |
| 8180/tcp | http | Apache Tomcat/Coyote JSP engine | 1.1 | not_verified |
| 8787/tcp | drb | Ruby DRb RMI |  | not_verified |
| 38021/tcp | status |  | 1 | not_verified |
| 43475/tcp | mountd |  | 1-3 | not_verified |
| 57741/tcp | nlockmgr |  | 1-4 | not_verified |
| 58870/tcp | java-rmi | GNU Classpath grmiregistry |  | not_verified |

## Evidence
- **nmap_service_enum** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -sT -sV --version-all -T4 -sU -p T:1-65535,U:53,67,69,123,137,138,161,162,500,514,520,623,1434,1900,4500,5353,5060,11211 --host-timeout 900s --stats-every 2s -oX - -iL out/engagement/20261211-074445-engagement-a6f2/evidence/nmap_service_enum/targets-001-20261211-074445.txt`
  - raw: `evidence/nmap_service_enum/nmap_service_enum-001-20261211-074445.xml` (sha256 `eec051891b430b65…`)
  - stderr: `evidence/nmap_service_enum/nmap_service_enum-001-20261211-074445.stderr`
- **web_recon** (`icepick-webrecon` 0.9.0, exit 0, completed)
  - argv: `(native) http://192.168.56.10:80/ http://192.168.56.10:5985/ https://192.168.56.10:5986/ http://192.168.56.10:47001/ http://192.168.56.11:5985/ https://192.168.56.11:5986/ http://192.168.56.11:47001/ http://192.168.56.22:80/ http://192.168.56.22:5985/ https://192.168.56.22:5986/ http://192.168.56.22:47001/ http://192.168.56.104:80/ http://192.168.56.104:8009/ http://192.168.56.104:8180/`
  - raw: `evidence/web_recon/web_recon-002-20261211-075434.json` (sha256 `b4ce7c93b8ece57e…`)
- **tool_check** (`dig` unknown, exit 0, completed)
  - argv: `dig @192.168.56.10 version.bind chaos txt`
  - raw: `evidence/tool_check/dns_recon-53-003-20261211-075515.txt` (sha256 `8ef22658097045c2…`)
- **tool_check** (`dig` unknown, exit 0, completed)
  - argv: `dig @192.168.56.10 version.bind chaos txt`
  - raw: `evidence/tool_check/dns_recon-53-003-20261211-075515.txt` (sha256 `f9a49bc58faa5ca3…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.10:80/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-80-003-20261211-075515.jsonl` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.10:80/ -w /tmp/tmp4p3dnbzg.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-80-003-20261211-075515.txt` (sha256 `953eeefdc73bbdea…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.10:80/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-80-003-20261211-075515.txt` (sha256 `64e33d604ca43902…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmp30n4n3uf.png http://192.168.56.10:80/`
  - raw: `evidence/screenshot/screenshot-80-003-20261211-075515.png` (sha256 `288a68991c68c526…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 139 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.10`
  - raw: `evidence/nse_check/smb_enum-139-003-20261211-075515.xml` (sha256 `1a415d654d401e5a…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 139 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.10`
  - raw: `evidence/nse_check/smb_signing-139-003-20261211-075515.xml` (sha256 `ac6820166f227866…`)
- **smb_enum_tool** (`enum4linux-ng` unknown, exit 0, completed)
  - argv: `enum4linux-ng -A -oJ /tmp/tmpa62btmv6 192.168.56.10`
  - raw: `evidence/smb_enum_tool/enum4linux-139-003-20261211-075515.json` (sha256 `f60d591d9ee58438…`)
- **netexec_smb** (`nxc` unknown, exit 0, completed)
  - argv: `nxc smb 192.168.56.10 --port 139 -u  -p  --shares --users --pass-pol`
  - raw: `evidence/netexec_smb/netexec_smb-139-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 389 --script ldap-rootdse,ldap-search --script-args ldap.maxobjects=50 -oX - 192.168.56.10`
  - raw: `evidence/nse_check/ldap_anon-389-003-20261211-075515.xml` (sha256 `3ada590ac2d3f6ec…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 445 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.10`
  - raw: `evidence/nse_check/smb_enum-445-003-20261211-075515.xml` (sha256 `39fae4aeaf889c02…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 445 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.10`
  - raw: `evidence/nse_check/smb_signing-445-003-20261211-075515.xml` (sha256 `5b3ee952ff363758…`)
- **smb_enum_tool** (`enum4linux-ng` unknown, exit 0, completed)
  - argv: `enum4linux-ng -A -oJ /tmp/tmp987mqvnk 192.168.56.10`
  - raw: `evidence/smb_enum_tool/enum4linux-445-003-20261211-075515.json` (sha256 `8b5e9d638b2f6a71…`)
- **netexec_smb** (`nxc` unknown, exit 0, completed)
  - argv: `nxc smb 192.168.56.10 --port 445 -u  -p  --shares --users --pass-pol`
  - raw: `evidence/netexec_smb/netexec_smb-445-003-20261211-075515.txt` (sha256 `c08e712450a0c195…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 636 --script ldap-rootdse,ldap-search --script-args ldap.maxobjects=50 -oX - 192.168.56.10`
  - raw: `evidence/nse_check/ldap_anon-636-003-20261211-075515.xml` (sha256 `50d1c38a48f1140f…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.10:636`
  - raw: `evidence/tool_check/sslscan-636-003-20261211-075515.txt` (sha256 `7fa89f0895f84166…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.10:636`
  - raw: `evidence/tls_native/tls_native-636-003-20261211-075515.json` (sha256 `1d11b45ca2e0a87c…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3268 --script ldap-rootdse,ldap-search --script-args ldap.maxobjects=50 -oX - 192.168.56.10`
  - raw: `evidence/nse_check/ldap_anon-3268-003-20261211-075515.xml` (sha256 `2b454ea9db51ce2a…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3269 --script ldap-rootdse,ldap-search --script-args ldap.maxobjects=50 -oX - 192.168.56.10`
  - raw: `evidence/nse_check/ldap_anon-3269-003-20261211-075515.xml` (sha256 `c57a05ebe7d864b8…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.10:3269`
  - raw: `evidence/tool_check/sslscan-3269-003-20261211-075515.txt` (sha256 `5f0c8daae191ffe3…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.10:3269`
  - raw: `evidence/tls_native/tls_native-3269-003-20261211-075515.json` (sha256 `278f622e5dca35ee…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3389 --script rdp-ntlm-info -oX - 192.168.56.10`
  - raw: `evidence/nse_check/rdp_ntlm_info-3389-003-20261211-075515.xml` (sha256 `7a9d5e51c60718ed…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.10:3389`
  - raw: `evidence/tool_check/sslscan-3389-003-20261211-075515.txt` (sha256 `92bf00cedb637d7a…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.10:3389`
  - raw: `evidence/tls_native/tls_native-3389-003-20261211-075515.json` (sha256 `250be612a673090f…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.10:5985/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-5985-003-20261211-075515.jsonl` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.10:5985/ -w /tmp/tmp25jh6ka5.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-5985-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.10:5985/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-5985-003-20261211-075515.txt` (sha256 `d66bfdb938bdaeee…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmp4kwhot6d.png http://192.168.56.10:5985/`
  - raw: `evidence/screenshot/screenshot-5985-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 5986 --script ssl-enum-ciphers,ssl-cert -oX - 192.168.56.10`
  - raw: `evidence/nse_check/tls_config-5986-003-20261211-075515.xml` (sha256 `52532b375686b1fe…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u https://192.168.56.10:5986/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-5986-003-20261211-075515.jsonl` (sha256 `2ad347f329603573…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u https://192.168.56.10:5986/ -w /tmp/tmppnd5o2c0.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-5986-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u https://192.168.56.10:5986/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-5986-003-20261211-075515.txt` (sha256 `aa91880946c48e5a…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.10:5986`
  - raw: `evidence/tool_check/sslscan-5986-003-20261211-075515.txt` (sha256 `c7af102083bd3de8…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.10:5986`
  - raw: `evidence/tls_native/tls_native-5986-003-20261211-075515.json` (sha256 `491fc1b429cfdd39…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmpuy4talwk.png https://192.168.56.10:5986/`
  - raw: `evidence/screenshot/screenshot-5986-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.10:47001/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-47001-003-20261211-075515.jsonl` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.10:47001/ -w /tmp/tmp7xxdl6my.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-47001-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.10:47001/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-47001-003-20261211-075515.txt` (sha256 `16f509c7204f7bf0…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmpmgq0xq4f.png http://192.168.56.10:47001/`
  - raw: `evidence/screenshot/screenshot-47001-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **tool_check** (`dig` unknown, exit 0, completed)
  - argv: `dig @192.168.56.11 version.bind chaos txt`
  - raw: `evidence/tool_check/dns_recon-53-003-20261211-075515.txt` (sha256 `f9a49bc58faa5ca3…`)
- **tool_check** (`dig` unknown, exit 0, completed)
  - argv: `dig @192.168.56.11 version.bind chaos txt`
  - raw: `evidence/tool_check/dns_recon-53-003-20261211-075515.txt` (sha256 `d8a81e38f57f52f9…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 139 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.11`
  - raw: `evidence/nse_check/smb_enum-139-003-20261211-075515.xml` (sha256 `ab0ada151adb7e39…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 139 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.11`
  - raw: `evidence/nse_check/smb_signing-139-003-20261211-075515.xml` (sha256 `bd4a83093a541f1e…`)
- **smb_enum_tool** (`enum4linux-ng` unknown, exit 0, completed)
  - argv: `enum4linux-ng -A -oJ /tmp/tmp4b53gysz 192.168.56.11`
  - raw: `evidence/smb_enum_tool/enum4linux-139-003-20261211-075515.json` (sha256 `74ea2f71ff394001…`)
- **netexec_smb** (`nxc` unknown, exit 0, completed)
  - argv: `nxc smb 192.168.56.11 --port 139 -u  -p  --shares --users --pass-pol`
  - raw: `evidence/netexec_smb/netexec_smb-139-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 389 --script ldap-rootdse,ldap-search --script-args ldap.maxobjects=50 -oX - 192.168.56.11`
  - raw: `evidence/nse_check/ldap_anon-389-003-20261211-075515.xml` (sha256 `c9b2c749f031552a…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 445 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.11`
  - raw: `evidence/nse_check/smb_enum-445-003-20261211-075515.xml` (sha256 `547c4a5a259d3ad6…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 445 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.11`
  - raw: `evidence/nse_check/smb_signing-445-003-20261211-075515.xml` (sha256 `d1231bf3043f816a…`)
- **smb_enum_tool** (`enum4linux-ng` unknown, exit 0, completed)
  - argv: `enum4linux-ng -A -oJ /tmp/tmpamktukc6 192.168.56.11`
  - raw: `evidence/smb_enum_tool/enum4linux-445-003-20261211-075515.json` (sha256 `ad779b3878b30679…`)
- **netexec_smb** (`nxc` unknown, exit 0, completed)
  - argv: `nxc smb 192.168.56.11 --port 445 -u  -p  --shares --users --pass-pol`
  - raw: `evidence/netexec_smb/netexec_smb-445-003-20261211-075515.txt` (sha256 `980c4ab416484c5b…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 636 --script ldap-rootdse,ldap-search --script-args ldap.maxobjects=50 -oX - 192.168.56.11`
  - raw: `evidence/nse_check/ldap_anon-636-003-20261211-075515.xml` (sha256 `d446da4512844361…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.11:636`
  - raw: `evidence/tool_check/sslscan-636-003-20261211-075515.txt` (sha256 `acb4b06a74f3388b…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.11:636`
  - raw: `evidence/tls_native/tls_native-636-003-20261211-075515.json` (sha256 `3d0d01dae1d29852…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3268 --script ldap-rootdse,ldap-search --script-args ldap.maxobjects=50 -oX - 192.168.56.11`
  - raw: `evidence/nse_check/ldap_anon-3268-003-20261211-075515.xml` (sha256 `75fe29e48fdaf155…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3269 --script ldap-rootdse,ldap-search --script-args ldap.maxobjects=50 -oX - 192.168.56.11`
  - raw: `evidence/nse_check/ldap_anon-3269-003-20261211-075515.xml` (sha256 `ca29b78ed6c82464…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.11:3269`
  - raw: `evidence/tool_check/sslscan-3269-003-20261211-075515.txt` (sha256 `6425bbb6d4499e38…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.11:3269`
  - raw: `evidence/tls_native/tls_native-3269-003-20261211-075515.json` (sha256 `d39e2b6c146ab88a…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3389 --script rdp-ntlm-info -oX - 192.168.56.11`
  - raw: `evidence/nse_check/rdp_ntlm_info-3389-003-20261211-075515.xml` (sha256 `5120ff4b74d4fe0d…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.11:3389`
  - raw: `evidence/tool_check/sslscan-3389-003-20261211-075515.txt` (sha256 `aed532a09db93686…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.11:3389`
  - raw: `evidence/tls_native/tls_native-3389-003-20261211-075515.json` (sha256 `ec24548f96490426…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.11:5985/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-5985-003-20261211-075515.jsonl` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.11:5985/ -w /tmp/tmpumohjsgw.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-5985-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.11:5985/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-5985-003-20261211-075515.txt` (sha256 `377ab51311528411…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmpw1romepq.png http://192.168.56.11:5985/`
  - raw: `evidence/screenshot/screenshot-5985-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 5986 --script ssl-enum-ciphers,ssl-cert -oX - 192.168.56.11`
  - raw: `evidence/nse_check/tls_config-5986-003-20261211-075515.xml` (sha256 `798fd9cddac58187…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u https://192.168.56.11:5986/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-5986-003-20261211-075515.jsonl` (sha256 `204b8a9bebcbf95f…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u https://192.168.56.11:5986/ -w /tmp/tmppq5g5r4x.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-5986-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u https://192.168.56.11:5986/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-5986-003-20261211-075515.txt` (sha256 `24c5849ce279e854…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.11:5986`
  - raw: `evidence/tool_check/sslscan-5986-003-20261211-075515.txt` (sha256 `c7ef4000dad24cf5…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.11:5986`
  - raw: `evidence/tls_native/tls_native-5986-003-20261211-075515.json` (sha256 `b04623dda9764be5…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmpf3o9a5xa.png https://192.168.56.11:5986/`
  - raw: `evidence/screenshot/screenshot-5986-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.11:47001/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-47001-003-20261211-075515.jsonl` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.11:47001/ -w /tmp/tmp2nndyhs6.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-47001-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.11:47001/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-47001-003-20261211-075515.txt` (sha256 `6541bf025a88eba5…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmpdm817vnt.png http://192.168.56.11:47001/`
  - raw: `evidence/screenshot/screenshot-47001-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.22:80/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-80-003-20261211-075515.jsonl` (sha256 `e65f8e77ec5dfdb8…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.22:80/ -w /tmp/tmp7g9913bu.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-80-003-20261211-075515.txt` (sha256 `8d960ba98d6d37fc…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.22:80/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-80-003-20261211-075515.txt` (sha256 `eaaf3ce4e624b60c…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmpj8iwlaq0.png http://192.168.56.22:80/`
  - raw: `evidence/screenshot/screenshot-80-003-20261211-075515.png` (sha256 `24c49bca2b28b165…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 139 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.22`
  - raw: `evidence/nse_check/smb_enum-139-003-20261211-075515.xml` (sha256 `d2cc6e20cfc0069f…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 139 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.22`
  - raw: `evidence/nse_check/smb_signing-139-003-20261211-075515.xml` (sha256 `1a69fca406605d01…`)
- **smb_enum_tool** (`enum4linux-ng` unknown, exit 0, completed)
  - argv: `enum4linux-ng -A -oJ /tmp/tmp7ss14_2s 192.168.56.22`
  - raw: `evidence/smb_enum_tool/enum4linux-139-003-20261211-075515.json` (sha256 `5dac64cf0da22db0…`)
- **netexec_smb** (`nxc` unknown, exit 0, completed)
  - argv: `nxc smb 192.168.56.22 --port 139 -u  -p  --shares --users --pass-pol`
  - raw: `evidence/netexec_smb/netexec_smb-139-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 445 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.22`
  - raw: `evidence/nse_check/smb_enum-445-003-20261211-075515.xml` (sha256 `2c6d54f25760d582…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 445 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.22`
  - raw: `evidence/nse_check/smb_signing-445-003-20261211-075515.xml` (sha256 `337d321a0d57c792…`)
- **smb_enum_tool** (`enum4linux-ng` unknown, exit 0, completed)
  - argv: `enum4linux-ng -A -oJ /tmp/tmpxq9o4f3a 192.168.56.22`
  - raw: `evidence/smb_enum_tool/enum4linux-445-003-20261211-075515.json` (sha256 `58eefad2ff92bb4f…`)
- **netexec_smb** (`nxc` unknown, exit 0, completed)
  - argv: `nxc smb 192.168.56.22 --port 445 -u  -p  --shares --users --pass-pol`
  - raw: `evidence/netexec_smb/netexec_smb-445-003-20261211-075515.txt` (sha256 `d23c689d0d21bcbc…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 1433 --script ms-sql-ntlm-info -oX - 192.168.56.22`
  - raw: `evidence/nse_check/mssql_ntlm_info-1433-003-20261211-075515.xml` (sha256 `a9efce8a6978b90b…`)
- **default_creds** (`nxc` unknown, exit 0, completed)
  - argv: `nxc mssql 192.168.56.22 --port 1433 --local-auth -u sa -p sql`
  - raw: `evidence/default_creds/default_creds-1433-003-20261211-075515.txt` (sha256 `ecbb19e0f2613f8a…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3389 --script rdp-ntlm-info -oX - 192.168.56.22`
  - raw: `evidence/nse_check/rdp_ntlm_info-3389-003-20261211-075515.xml` (sha256 `268b581acec74aa9…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.22:3389`
  - raw: `evidence/tool_check/sslscan-3389-003-20261211-075515.txt` (sha256 `a52b4d675ff30ef1…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.22:3389`
  - raw: `evidence/tls_native/tls_native-3389-003-20261211-075515.json` (sha256 `1ff53acb2d0aaf38…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.22:5985/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-5985-003-20261211-075515.jsonl` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.22:5985/ -w /tmp/tmpmyaftaoi.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-5985-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.22:5985/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-5985-003-20261211-075515.txt` (sha256 `9001b7f667eb5bbb…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmpvrugxwut.png http://192.168.56.22:5985/`
  - raw: `evidence/screenshot/screenshot-5985-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 5986 --script ssl-enum-ciphers,ssl-cert -oX - 192.168.56.22`
  - raw: `evidence/nse_check/tls_config-5986-003-20261211-075515.xml` (sha256 `1e58a75b0a323038…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u https://192.168.56.22:5986/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-5986-003-20261211-075515.jsonl` (sha256 `9dfdaca507989deb…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u https://192.168.56.22:5986/ -w /tmp/tmp7zcjo2bu.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-5986-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u https://192.168.56.22:5986/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-5986-003-20261211-075515.txt` (sha256 `73364615e1dac9ec…`)
- **tool_check** (`sslscan` unknown, exit 0, completed)
  - argv: `sslscan --no-colour 192.168.56.22:5986`
  - raw: `evidence/tool_check/sslscan-5986-003-20261211-075515.txt` (sha256 `c3f9d283a483e775…`)
- **tls_native** (`icepick-tls` unknown, exit 0, completed)
  - argv: `(native-tls) 192.168.56.22:5986`
  - raw: `evidence/tls_native/tls_native-5986-003-20261211-075515.json` (sha256 `75614736a01db911…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmpzqoswo27.png https://192.168.56.22:5986/`
  - raw: `evidence/screenshot/screenshot-5986-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.22:47001/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-47001-003-20261211-075515.jsonl` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.22:47001/ -w /tmp/tmpghb484yb.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-47001-003-20261211-075515.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.22:47001/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-47001-003-20261211-075515.txt` (sha256 `2cc54ab490fb848a…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmp7a1ok5ci.png http://192.168.56.22:47001/`
  - raw: `evidence/screenshot/screenshot-47001-003-20261211-075515.png` (sha256 `d36cadd5a746fe7f…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 49805 --script ms-sql-ntlm-info -oX - 192.168.56.22`
  - raw: `evidence/nse_check/mssql_ntlm_info-49805-003-20261211-075515.xml` (sha256 `394756437684a91e…`)
- **default_creds** (`nxc` unknown, exit 0, completed)
  - argv: `nxc mssql 192.168.56.22 --port 49805 --local-auth -u sa -p sql`
  - raw: `evidence/default_creds/default_creds-49805-003-20261211-075515.txt` (sha256 `e7b9697cf5c62aea…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 21 --script ftp-vsftpd-backdoor -oX - 192.168.56.104`
  - raw: `evidence/nse_check/ftp_vsftpd_backdoor-21-003-20261211-075515.xml` (sha256 `cb21517b34d716d7…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 21 --script ftp-anon -oX - 192.168.56.104`
  - raw: `evidence/nse_check/ftp_anonymous-21-003-20261211-075515.xml` (sha256 `e823ccef65653ba0…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 22 --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods -oX - 192.168.56.104`
  - raw: `evidence/nse_check/ssh_enum-22-003-20261211-075515.xml` (sha256 `aba07625368858c5…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 25 --script smtp-enum-users -oX - 192.168.56.104`
  - raw: `evidence/nse_check/smtp_user_enum-25-003-20261211-075515.xml` (sha256 `f447a6fa080f6944…`)
- **tool_check** (`dig` unknown, exit 0, completed)
  - argv: `dig @192.168.56.104 version.bind chaos txt`
  - raw: `evidence/tool_check/dns_recon-53-003-20261211-075515.txt` (sha256 `259f12942b9ba837…`)
- **tool_check** (`dig` unknown, exit 0, completed)
  - argv: `dig @192.168.56.104 version.bind chaos txt`
  - raw: `evidence/tool_check/dns_recon-53-003-20261211-075515.txt` (sha256 `259f12942b9ba837…`)
- **tool_check** (`nuclei` unknown, exit 0, completed)
  - argv: `nuclei -u http://192.168.56.104:80/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-80-003-20261211-075515.jsonl` (sha256 `218b7cc982d6be74…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104:80/ -w /tmp/tmpxw0y2e3p.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-80-003-20261211-075515.txt` (sha256 `fb4a87a6e0f74b06…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.104:80/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-80-003-20261211-075515.txt` (sha256 `39f997067f06ba34…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmp04tmf8zs.png http://192.168.56.104:80/`
  - raw: `evidence/screenshot/screenshot-80-003-20261211-075515.png` (sha256 `cb5da2494108da69…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 111 --script nfs-showmount,nfs-ls -oX - 192.168.56.104`
  - raw: `evidence/nse_check/nfs_exports-111-003-20261211-075515.xml` (sha256 `42ce4b31b43647c5…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 111 --script rpcinfo -oX - 192.168.56.104`
  - raw: `evidence/nse_check/rpc_enum-111-003-20261211-075515.xml` (sha256 `a19e55de10198568…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 139 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.104`
  - raw: `evidence/nse_check/smb_enum-139-003-20261211-075515.xml` (sha256 `6a23bb9fe8b26a06…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 139 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.104`
  - raw: `evidence/nse_check/smb_signing-139-003-20261211-075515.xml` (sha256 `bf906f1b9692d32e…`)
- **smb_enum_tool** (`enum4linux-ng` unknown, exit 0, completed)
  - argv: `enum4linux-ng -A -oJ /tmp/tmpzq6hsxn3 192.168.56.104`
  - raw: `evidence/smb_enum_tool/enum4linux-139-003-20261211-075515.json` (sha256 `a71411028fcff261…`)
- **netexec_smb** (`nxc` unknown, exit 0, completed)
  - argv: `nxc smb 192.168.56.104 --port 139 -u  -p  --shares --users --pass-pol`
  - raw: `evidence/netexec_smb/netexec_smb-139-003-20261211-075515.txt` (sha256 `db3da0bef15c97f6…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 445 --script smb-os-discovery,smb-enum-shares -oX - 192.168.56.104`
  - raw: `evidence/nse_check/smb_enum-445-003-20261211-075515.xml` (sha256 `b62677a8df01d5a7…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 445 --script smb2-security-mode,smb-security-mode -oX - 192.168.56.104`
  - raw: `evidence/nse_check/smb_signing-445-003-20261211-075515.xml` (sha256 `92136ec802e30f89…`)
- **smb_enum_tool** (`enum4linux-ng` unknown, exit 0, completed)
  - argv: `enum4linux-ng -A -oJ /tmp/tmpcyxq58_y 192.168.56.104`
  - raw: `evidence/smb_enum_tool/enum4linux-445-003-20261211-075515.json` (sha256 `883ea44cad943f0a…`)
- **netexec_smb** (`nxc` unknown, exit 0, completed)
  - argv: `nxc smb 192.168.56.104 --port 445 -u  -p  --shares --users --pass-pol`
  - raw: `evidence/netexec_smb/netexec_smb-445-003-20261211-075515.txt` (sha256 `b0126f2152427818…`)
- **nse_check** (`nmap` 7.93, exit 1, completed)
  - argv: `nmap -Pn -sT -p 512 --script rexec-brute,rlogin-brute,rsh-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
  - raw: `evidence/nse_check/rservices_creds-512-003-20261211-075515.xml` (sha256 `09d9d8dbc36273fa…`)
- **nse_check** (`nmap` 7.93, exit 1, completed)
  - argv: `nmap -Pn -sT -p 513 --script rexec-brute,rlogin-brute,rsh-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
  - raw: `evidence/nse_check/rservices_creds-513-003-20261211-075515.xml` (sha256 `ae3b79e1e1452ee2…`)
- **nse_check** (`nmap` 7.93, exit 1, completed)
  - argv: `nmap -Pn -sT -p 514 --script rexec-brute,rlogin-brute,rsh-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
  - raw: `evidence/nse_check/rservices_creds-514-003-20261211-075515.xml` (sha256 `1d4d65af51ddb11b…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 1099 --script rmi-dumpregistry -oX - 192.168.56.104`
  - raw: `evidence/nse_check/rmi_registry-1099-003-20261211-075515.xml` (sha256 `8721f1540a4e7cff…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 1099 --script rmi-vuln-classloader -oX - 192.168.56.104`
  - raw: `evidence/nse_check/rmi_classloader-1099-003-20261211-075515.xml` (sha256 `79890b56bf9d343d…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 2049 --script nfs-showmount,nfs-ls -oX - 192.168.56.104`
  - raw: `evidence/nse_check/nfs_exports-2049-003-20261211-075515.xml` (sha256 `b8240030fa4cb238…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 2121 --script ftp-vsftpd-backdoor -oX - 192.168.56.104`
  - raw: `evidence/nse_check/ftp_vsftpd_backdoor-2121-003-20261211-075515.xml` (sha256 `45d89ec331c2dbc7…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 2121 --script ftp-anon -oX - 192.168.56.104`
  - raw: `evidence/nse_check/ftp_anonymous-2121-003-20261211-075515.xml` (sha256 `8c3c80eaffc3b967…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3306 --script mysql-empty-password -oX - 192.168.56.104`
  - raw: `evidence/nse_check/mysql_empty_password-3306-003-20261211-075515.xml` (sha256 `df56eda267e8e4e8…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 3632 --script distcc-cve2004-2687 -oX - 192.168.56.104`
  - raw: `evidence/nse_check/distcc_rce-3632-003-20261211-075515.xml` (sha256 `6a5a19a9ef56f962…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 5432 --script pgsql-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
  - raw: `evidence/nse_check/postgres_default_creds-5432-003-20261211-075515.xml` (sha256 `d56d14c69eca189a…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 5900 --script realvnc-auth-bypass,vnc-brute --script-args userdb=/workspace/icepick/wordlists/default-user.lst,passdb=/workspace/icepick/wordlists/default-pass.lst,brute.firstonly=true,brute.retries=1,unpwdb.timelimit=40s -oX - 192.168.56.104`
  - raw: `evidence/nse_check/vnc_weak_auth-5900-003-20261211-075515.xml` (sha256 `716a3ed6d57f0cf7…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 6000 --script x11-access -oX - 192.168.56.104`
  - raw: `evidence/nse_check/x11_open-6000-003-20261211-075515.xml` (sha256 `ae33db965ca5f6a4…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 6667 --script irc-unrealircd-backdoor -oX - 192.168.56.104`
  - raw: `evidence/nse_check/irc_unrealircd_backdoor-6667-003-20261211-075515.xml` (sha256 `19fb90773c58b27e…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 6697 --script irc-unrealircd-backdoor -oX - 192.168.56.104`
  - raw: `evidence/nse_check/irc_unrealircd_backdoor-6697-003-20261211-075515.xml` (sha256 `cdf6f924c1a34271…`)
- **tool_check** (`nuclei` unknown, exit None, completed)
  - argv: `nuclei -u http://192.168.56.104:8180/ -jsonl -silent -nc -tags exposure,exposures,misconfig,misconfiguration,config,backup,tech,cve,default-login,disclosure,takeover -severity low,medium,high,critical -rate-limit 150 -c 25 -timeout 6 -retries 1`
  - raw: `evidence/tool_check/nuclei-8180-003-20261211-075515.jsonl` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104:8180/ -w /tmp/tmp8t36orjd.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/content_discovery-8180-003-20261211-075515.txt` (sha256 `be052f09bab6af03…`)
- **tool_check** (`sqlmap` unknown, exit 0, completed)
  - argv: `sqlmap -u http://192.168.56.104:8180/ --batch --crawl=1 --forms --level=1 --risk=1 --smart --flush-session --disable-coloring --threads=4`
  - raw: `evidence/tool_check/sqlmap-8180-003-20261211-075515.txt` (sha256 `f52f8f4235bba599…`)
- **screenshot** (`chromium` unknown, exit 0, completed)
  - argv: `/usr/bin/chromium --headless=new --disable-gpu --no-sandbox --hide-scrollbars --ignore-certificate-errors --window-size=1280,800 --virtual-time-budget=6000 --screenshot=/tmp/tmp51mkkr8_.png http://192.168.56.104:8180/`
  - raw: `evidence/screenshot/screenshot-8180-003-20261211-075515.png` (sha256 `ce8da74e73f4b563…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 43475 --script nfs-showmount,nfs-ls -oX - 192.168.56.104`
  - raw: `evidence/nse_check/nfs_exports-43475-003-20261211-075515.xml` (sha256 `1c073bf9fd41ced1…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 58870 --script rmi-dumpregistry -oX - 192.168.56.104`
  - raw: `evidence/nse_check/rmi_registry-58870-003-20261211-075515.xml` (sha256 `a7e23820d34b74bb…`)
- **nse_check** (`nmap` 7.93, exit 0, completed)
  - argv: `nmap -Pn -sT -p 58870 --script rmi-vuln-classloader -oX - 192.168.56.104`
  - raw: `evidence/nse_check/rmi_classloader-58870-003-20261211-075515.xml` (sha256 `abb3dcfb6d1e2738…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.10/aspnet_client/ -w /tmp/tmp18vx7fd9.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-0-004-20261211-075914.txt` (sha256 `f96fcb880db31694…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.10/certenroll/ -w /tmp/tmp3zdxxyxf.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-1-004-20261211-075914.txt` (sha256 `b5bc2abbeef57eef…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.10/certsrv/ -w /tmp/tmp2m63ufoj.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-2-004-20261211-075914.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.22/aspnet_client/ -w /tmp/tmp5_7_dg39.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-3-004-20261211-075914.txt` (sha256 `141c50aa6521052f…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.22/upload/ -w /tmp/tmp45u_f45r.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-4-004-20261211-075914.txt` (sha256 `3abd9a262f38b413…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104/phpMyAdmin/ -w /tmp/tmp2s01uh93.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-5-004-20261211-075914.txt` (sha256 `c3f5b811931716f3…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104/test/ -w /tmp/tmprmryo35j.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-6-004-20261211-075914.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104/dav/ -w /tmp/tmpeclfw4ft.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-7-004-20261211-075914.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104/index/ -w /tmp/tmpmcsom43n.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-8-004-20261211-075914.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104/phpinfo/ -w /tmp/tmpk6lvecdq.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-9-004-20261211-075914.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104/twiki/ -w /tmp/tmpgo8ivfqh.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-80-10-004-20261211-075914.txt` (sha256 `fe7b9eaaffe30c4f…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104:8180/admin/ -w /tmp/tmp9xqe02b7.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-8180-11-004-20261211-075914.txt` (sha256 `186f37ae8f535928…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104:8180/WEB-INF/ -w /tmp/tmpyl_0ovqh.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-8180-12-004-20261211-075914.txt` (sha256 `c07da2150c68d417…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104:8180/webdav/ -w /tmp/tmpnhk8wbib.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-8180-13-004-20261211-075914.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104:8180/host-manager/ -w /tmp/tmpmcdl9p61.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-8180-14-004-20261211-075914.txt` (sha256 `25a2729d82083cd4…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104:8180/manager/status/ -w /tmp/tmpbblh6ir9.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-8180-15-004-20261211-075914.txt` (sha256 `e3b0c44298fc1c14…`)
- **tool_check** (`feroxbuster` unknown, exit 0, completed)
  - argv: `feroxbuster -u http://192.168.56.104:8180/manager/html/ -w /tmp/tmpw0o2yc1q.txt --silent -k --no-recursion --json -s 200,301,302,401,403 -t 20`
  - raw: `evidence/tool_check/followup-8180-16-004-20261211-075914.txt` (sha256 `e3b0c44298fc1c14…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json Microsoft IIS httpd 10.0`
  - raw: `evidence/exploit_research/searchsploit-Microsoft-IIS-httpd-10-0-005-20261211-080106.json` (sha256 `e9d6a657bd66476a…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json NTP`
  - raw: `evidence/exploit_research/searchsploit-NTP-v3-005-20261211-080106.json` (sha256 `5978f3d47e8cd93a…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json Microsoft Windows RPC over HTTP 1.0`
  - raw: `evidence/exploit_research/searchsploit-Microsoft-Windows-RPC-over-HTTP-1-0-005-20261211-080106.json` (sha256 `67867f39721d5b70…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json Microsoft HTTPAPI httpd 2.0`
  - raw: `evidence/exploit_research/searchsploit-Microsoft-HTTPAPI-httpd-2-0-005-20261211-080106.json` (sha256 `bb689abd71dd74d5…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json Microsoft SQL Server 2019 15.00`
  - raw: `evidence/exploit_research/searchsploit-Microsoft-SQL-Server-2019-15-00-2000-005-20261211-080106.json` (sha256 `83e825fb8f186494…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json vsftpd 2.3`
  - raw: `evidence/exploit_research/searchsploit-vsftpd-2-3-4-005-20261211-080106.json` (sha256 `39ef743a7ec98996…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json OpenSSH 4.7`
  - raw: `evidence/exploit_research/searchsploit-OpenSSH-4-7p1-Debian-8ubuntu1-005-20261211-080106.json` (sha256 `75673857b0d44d60…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json ISC BIND 9.4`
  - raw: `evidence/exploit_research/searchsploit-ISC-BIND-9-4-2-005-20261211-080106.json` (sha256 `21c2e94c7da156c3…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json Apache httpd 2.2`
  - raw: `evidence/exploit_research/searchsploit-Apache-httpd-2-2-8-005-20261211-080106.json` (sha256 `d662c96a6fa45812…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json Samba smbd 3`
  - raw: `evidence/exploit_research/searchsploit-Samba-smbd-3-X---4-X-005-20261211-080106.json` (sha256 `a1f77d53a2d5ae04…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json ProFTPD 1.3`
  - raw: `evidence/exploit_research/searchsploit-ProFTPD-1-3-1-005-20261211-080106.json` (sha256 `0e3a643cad580e41…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json MySQL 5.0`
  - raw: `evidence/exploit_research/searchsploit-MySQL-5-0-51a-3ubuntu5-005-20261211-080106.json` (sha256 `0f2a5d7f40d2024a…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json distccd`
  - raw: `evidence/exploit_research/searchsploit-distccd-v1-005-20261211-080106.json` (sha256 `0dd09bc8a8be39a9…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json PostgreSQL DB 8.3`
  - raw: `evidence/exploit_research/searchsploit-PostgreSQL-DB-8-3-0---8-3-7-005-20261211-080106.json` (sha256 `29fcf5594029131c…`)
- **exploit_research** (`searchsploit` unknown, exit 0, completed)
  - argv: `searchsploit --json Apache Tomcat/Coyote JSP engine 1.1`
  - raw: `evidence/exploit_research/searchsploit-Apache-Tomcat-Coyote-JSP-engine-1-1-005-20261211-080106.json` (sha256 `0eb4ed3ae081d87f…`)
- **smb_spider** (`smbclient` unknown, exit 0, completed)
  - argv: `smbclient -L //192.168.56.11 -N`
  - raw: `evidence/smb_spider/smb-spider-192-168-56-11-006-20261211-080110.txt` (sha256 `9e07cff43900bc66…`)
- **smb_spider** (`smbclient` unknown, exit 0, completed)
  - argv: `smbclient -L //192.168.56.104 -N`
  - raw: `evidence/smb_spider/smb-spider-192-168-56-104-006-20261211-080110.txt` (sha256 `2abdc9f8f0c57f3f…`)
- **db_loot** (`mysql` unknown, exit 0, completed)
  - argv: `mysql -h 192.168.56.104 -P 3306 -u root --skip-ssl -N -e show databases;`
  - raw: `evidence/db_loot/mysql_databases-192-168-56-104-3306-007-20261211-080111.txt` (sha256 `97d4318ded286fe9…`)
- **db_loot** (`psql` unknown, exit 0, completed)
  - argv: `psql postgresql://postgres:p******s@192.168.56.104:5432/postgres -At -c SELECT datname FROM pg_database WHERE NOT datistemplate;`
  - raw: `evidence/db_loot/pgsql_databases-192-168-56-104-5432-007-20261211-080111.txt` (sha256 `267da420142b5118…`)
- **db_loot** (`psql` unknown, exit 0, completed)
  - argv: `psql postgresql://postgres:p******s@192.168.56.104:5432/postgres -At -F : -c SELECT passwd, usename FROM pg_shadow WHERE passwd IS NOT NULL;`
  - raw: `evidence/db_loot/postgres-hashes-192-168-56-104-5432-007-20261211-080111.txt` (sha256 `eeb337f9f5b2c1db…`)
- **kerberos** (`icepick-kerberos` 0.9.0, exit 0, completed)
  - argv: `(native) as-req krbtgt/NORTH.SEVENKINGDOMS.LOCAL users=61`
  - raw: `evidence/kerberos/krb-userenum-192-168-56-10-NORTH-SEVENKINGDOMS-LOCAL-008-20261211-080112.json` (sha256 `bdec79f1225cf929…`)
- **kerberos** (`icepick-kerberos` 0.9.0, exit 0, completed)
  - argv: `(native) as-req krbtgt/SEVENKINGDOMS.LOCAL users=61`
  - raw: `evidence/kerberos/krb-userenum-192-168-56-10-SEVENKINGDOMS-LOCAL-008-20261211-080112.json` (sha256 `40a7efd1f70f3a3d…`)
- **kerberos** (`icepick-kerberos` 0.9.0, exit 0, completed)
  - argv: `(native) as-req krbtgt/WORKGROUP users=61`
  - raw: `evidence/kerberos/krb-userenum-192-168-56-10-WORKGROUP-008-20261211-080112.json` (sha256 `dfeaf41f61c96530…`)
- **kerberos** (`icepick-kerberos` 0.9.0, exit 0, completed)
  - argv: `(native) as-req krbtgt/NORTH.SEVENKINGDOMS.LOCAL users=61`
  - raw: `evidence/kerberos/krb-userenum-192-168-56-11-NORTH-SEVENKINGDOMS-LOCAL-008-20261211-080112.json` (sha256 `d2a522f515950ed4…`)
- **kerberos** (`icepick-kerberos` 0.9.0, exit 0, completed)
  - argv: `(native) as-req krbtgt/SEVENKINGDOMS.LOCAL users=61`
  - raw: `evidence/kerberos/krb-userenum-192-168-56-11-SEVENKINGDOMS-LOCAL-008-20261211-080112.json` (sha256 `9d607401cb2bca2f…`)
- **kerberos** (`icepick-kerberos` 0.9.0, exit 0, completed)
  - argv: `(native) as-req krbtgt/WORKGROUP users=61`
  - raw: `evidence/kerberos/krb-userenum-192-168-56-11-WORKGROUP-008-20261211-080112.json` (sha256 `9a6ae770eef5f967…`)
- **ad_enum** (`rpcclient` 7.93, exit 0, completed)
  - argv: `rpcclient -U north.sevenkingdoms.local\robb.stark //192.168.56.10 -c enumdomusers;enumdomgroups;querygroupmem`
  - raw: `evidence/ad_enum/ad-authed-192-168-56-10-009-20261211-080112.json` (sha256 `cb149016d1fc0ac0…`)
- **ad_enum** (`rpcclient` 7.93, exit 0, completed)
  - argv: `rpcclient -U north.sevenkingdoms.local\robb.stark //192.168.56.11 -c enumdomusers;enumdomgroups;querygroupmem`
  - raw: `evidence/ad_enum/ad-authed-192-168-56-11-009-20261211-080112.json` (sha256 `fa611ef8d7a81df5…`)
- **smb_enum** (`smbclient` 7.93, exit 0, completed)
  - argv: `smbclient -L //192.168.56.10 -U north.sevenkingdoms.local\robb.stark`
  - raw: `evidence/smb_enum/smb-authed-192-168-56-10-010-20261211-080135.json` (sha256 `061211c4dbb25f36…`)
- **smb_enum** (`smbclient` 7.93, exit 0, completed)
  - argv: `smbclient -L //192.168.56.11 -U north.sevenkingdoms.local\robb.stark`
  - raw: `evidence/smb_enum/smb-authed-192-168-56-11-010-20261211-080135.json` (sha256 `f51ced492c3e3c10…`)
- **smb_enum** (`smbclient` 7.93, exit 0, completed)
  - argv: `smbclient -L //192.168.56.22 -U north.sevenkingdoms.local\robb.stark`
  - raw: `evidence/smb_enum/smb-authed-192-168-56-22-010-20261211-080135.json` (sha256 `71e7156f872c2ba7…`)
- **kali_tools** (`GetUserSPNs` impacket, exit 0, completed)
  - argv: `GetUserSPNs north.sevenkingdoms.local/robb.stark -dc-ip 192.168.56.11 -request`

---
_Version-based service hints are not confirmed vulnerabilities; verify against the live host and backported fixes (design §8)._
