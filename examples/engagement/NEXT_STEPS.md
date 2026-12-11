# Next steps

Operator guidance generated from this run. Suggestions only - nothing here was executed against the targets. Run only what you are authorised to.

## Quick wins

- **[CONFIRMED] Apache httpd 2.2.8 < 2.4.69 - 74 known vulnerabilities** (192.168.56.104)
  - Upgrade Apache httpd to 2.4.69 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
  - refs: CVE-2010-0425, CVE-2009-3555, CVE-2021-39275, CVE-2021-44790, CVE-2022-22720, CVE-2022-31813, CVE-2026-28780, CVE-2022-22721
- **[CONFIRMED] OpenSSH 4.7p1 < 10.6 - 62 known vulnerabilities** (192.168.56.104)
  - Upgrade OpenSSH to 10.6 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
  - refs: CVE-2010-4478, CVE-2016-1908, CVE-2023-38408, CVE-2015-5600, CVE-2026-123158, CVE-2015-8325, CVE-2016-10012, CVE-2026-60002
- **[CONFIRMED] PostgreSQL 8.3 < 14.23 - 55 known vulnerabilities** (192.168.56.104)
  - Upgrade PostgreSQL to 14.23 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
  - refs: CVE-2019-10211, CVE-2015-3166, CVE-2015-0244, CVE-2018-1115, CVE-2015-0241, CVE-2015-0242, CVE-2015-0243, CVE-2020-25695
- **[CONFIRMED] Samba 3 < 4.19.2 - 52 known vulnerabilities** (192.168.56.104)
  - Upgrade Samba to 4.19.2 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
  - refs: CVE-2004-1154, CVE-2004-0882, CVE-2007-2446, CVE-2012-1182, CVE-2022-45141, CVE-2007-4572, CVE-2007-5398, CVE-2007-6015
- **[CONFIRMED] Verified: MySQL empty root password** (192.168.56.104)
  - Set a strong MySQL root password and restrict remote access.
- **[CONFIRMED] Verified: PostgreSQL default/weak credentials** (192.168.56.104)
  - Set a strong PostgreSQL password and restrict remote access to trusted hosts.
- **[CONFIRMED] Verified: distcc daemon RCE** (192.168.56.104)
  - Disable distccd or restrict it to trusted build hosts.
- **[CONFIRMED] Verified: nuclei templated web scan** (192.168.56.10, 192.168.56.104, 192.168.56.11, 192.168.56.22)
  - Review and remediate each reported issue.
- **[CONFIRMED] Verified: vsftpd 2.3.4 backdoor** (192.168.56.104)
  - Rebuild the host; a backdoored vsftpd indicates compromise.
- **[CONFIRMED] distcc daemon exposed (remote code execution risk)** (192.168.56.104)
  - Disable distccd or firewall it to trusted build hosts only.
- **[CONFIRMED] vsftpd 2.3.4 < 3.0.2 - 2 known vulnerabilities** (192.168.56.104)
  - Upgrade vsftpd to 3.0.2 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
  - refs: CVE-2011-2523, CVE-2015-1419
- **[CONFIRMED] MySQL 5.0.51a < 8.0.32 - 208 known vulnerabilities** (192.168.56.104)
  - Upgrade MySQL to 8.0.32 or later. Distributions often backport fixes without changing the banner, so confirm the installed package version before relying on this.
  - refs: CVE-2009-2446, CVE-2017-15945, CVE-2016-3440, CVE-2020-1967, CVE-2008-0226, CVE-2009-4484, CVE-2023-21980, CVE-2009-4028

## Enumeration by host

### 192.168.56.10

#### 53/tcp domain - DNS enumeration
_Zone transfers and open resolvers leak internal names and enable abuse._
- Attempt a zone transfer and enumerate records (replace the domain).
  - `dnsrecon -n 192.168.56.10 -d <domain>`
  - `dig axfr @192.168.56.10 <domain>`

#### 53/udp domain - DNS enumeration
_Zone transfers and open resolvers leak internal names and enable abuse._
- Attempt a zone transfer and enumerate records (replace the domain).
  - `dnsrecon -n 192.168.56.10 -d <domain>`
  - `dig axfr @192.168.56.10 <domain>`

#### 80/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.10:80 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.10:80 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.10:80 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.10:80 ; nikto -h http://192.168.56.10:80`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 88/tcp kerberos-sec
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 123/udp ntp
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 135/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 137/udp netbios-ns - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.10 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.10`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p137 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.10`
  - `searchsploit samba <version>`

#### 139/tcp netbios-ssn - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.10 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.10`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p139 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.10`
  - `searchsploit samba <version>`

#### 389/tcp ldap
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 445/tcp microsoft-ds - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.10 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.10`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p445 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.10`
  - `searchsploit samba <version>`

#### 464/tcp kpasswd5
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 593/tcp ncacn_http
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 636/tcp ldap
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 3268/tcp ldap
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 3269/tcp ldap
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 3389/tcp ms-wbt-server
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 5985/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.10:5985 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.10:5985 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.10:5985 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.10:5985 ; nikto -h http://192.168.56.10:5985`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 5986/tcp https - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u https://192.168.56.10:5986 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u https://192.168.56.10:5986 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u https://192.168.56.10:5986 -tags exposure,misconfig,cve`
  - `whatweb https://192.168.56.10:5986 ; nikto -h https://192.168.56.10:5986`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 9389/tcp mc-nmf
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 47001/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.10:47001 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.10:47001 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.10:47001 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.10:47001 ; nikto -h http://192.168.56.10:47001`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 49664/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49665/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49666/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49668/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49669/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49674/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49695/tcp ncacn_http
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49696/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49698/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49701/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49711/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49729/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49779/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

### 192.168.56.11

#### 53/tcp domain - DNS enumeration
_Zone transfers and open resolvers leak internal names and enable abuse._
- Attempt a zone transfer and enumerate records (replace the domain).
  - `dnsrecon -n 192.168.56.11 -d <domain>`
  - `dig axfr @192.168.56.11 <domain>`

#### 53/udp domain - DNS enumeration
_Zone transfers and open resolvers leak internal names and enable abuse._
- Attempt a zone transfer and enumerate records (replace the domain).
  - `dnsrecon -n 192.168.56.11 -d <domain>`
  - `dig axfr @192.168.56.11 <domain>`

#### 88/tcp kerberos-sec
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 123/udp ntp
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 135/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 137/udp netbios-ns - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.11 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.11`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p137 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.11`
  - `searchsploit samba <version>`

#### 139/tcp netbios-ssn - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.11 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.11`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p139 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.11`
  - `searchsploit samba <version>`

#### 389/tcp ldap
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 445/tcp microsoft-ds - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.11 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.11`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p445 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.11`
  - `searchsploit samba <version>`

#### 464/tcp kpasswd5
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 593/tcp ncacn_http
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 636/tcp ldap
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 3268/tcp ldap
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 3269/tcp ldap
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 3389/tcp ms-wbt-server
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 5985/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.11:5985 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.11:5985 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.11:5985 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.11:5985 ; nikto -h http://192.168.56.11:5985`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 5986/tcp https - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u https://192.168.56.11:5986 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u https://192.168.56.11:5986 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u https://192.168.56.11:5986 -tags exposure,misconfig,cve`
  - `whatweb https://192.168.56.11:5986 ; nikto -h https://192.168.56.11:5986`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 9389/tcp mc-nmf
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 47001/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.11:47001 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.11:47001 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.11:47001 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.11:47001 ; nikto -h http://192.168.56.11:47001`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 49664/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49665/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49666/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49668/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49673/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49696/tcp ncacn_http
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49697/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49703/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49707/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49758/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 50198/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

### 192.168.56.22

#### 80/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.22:80 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.22:80 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.22:80 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.22:80 ; nikto -h http://192.168.56.22:80`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 135/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 137/udp netbios-ns - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.22 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.22`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p137 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.22`
  - `searchsploit samba <version>`

#### 139/tcp netbios-ssn - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.22 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.22`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p139 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.22`
  - `searchsploit samba <version>`

#### 445/tcp microsoft-ds - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.22 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.22`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p445 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.22`
  - `searchsploit samba <version>`

#### 1433/tcp ms-sql-s - MySQL enumeration
_Blank/default root passwords and remote access expose the whole database._
- Probe empty/default credentials and server info.
  - `nmap -p1433 --script mysql-info,mysql-empty-password 192.168.56.22`
  - `mysql -h 192.168.56.22 -P 1433 -u root`

#### 3389/tcp ms-wbt-server
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 5985/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.22:5985 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.22:5985 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.22:5985 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.22:5985 ; nikto -h http://192.168.56.22:5985`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 5986/tcp https - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u https://192.168.56.22:5986 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u https://192.168.56.22:5986 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u https://192.168.56.22:5986 -tags exposure,misconfig,cve`
  - `whatweb https://192.168.56.22:5986 ; nikto -h https://192.168.56.22:5986`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 47001/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.22:47001 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.22:47001 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.22:47001 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.22:47001 ; nikto -h http://192.168.56.22:47001`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 49664/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49665/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49666/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49667/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49668/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49669/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49670/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 49805/tcp ms-sql-s - MySQL enumeration
_Blank/default root passwords and remote access expose the whole database._
- Probe empty/default credentials and server info.
  - `nmap -p49805 --script mysql-info,mysql-empty-password 192.168.56.22`
  - `mysql -h 192.168.56.22 -P 49805 -u root`

#### 55088/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 55116/tcp msrpc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

### 192.168.56.104

#### 21/tcp ftp - FTP enumeration
_Often allows anonymous access or runs a backdoored daemon._
- Check anonymous access and the banner/version.
  - `nmap -p21 --script ftp-anon,ftp-syst 192.168.56.104`
  - `ftp 192.168.56.104 21`

#### 22/tcp ssh - SSH enumeration
_Remote admin surface - weak passwords, exposed keys and old versions are footholds._
- Fingerprint version, auth methods and algorithms.
  - `nmap -p22 --script ssh2-enum-algos,ssh-auth-methods 192.168.56.104`
  - `ssh -v 192.168.56.104 -p 22`

#### 23/tcp telnet - Telnet enumeration
_Cleartext protocol - credentials can be sniffed and devices often ship default logins._
- Connect, read the banner, note the device/OS for a default-credential lookup.
  - `telnet 192.168.56.104 23`

#### 25/tcp smtp - SMTP enumeration
_Can leak valid usernames and the mail server/version._
- Enumerate commands and (carefully) valid users.
  - `nmap -p25 --script smtp-commands,smtp-enum-users 192.168.56.104`
  - `smtp-user-enum -M VRFY -U users.txt -t 192.168.56.104`

#### 53/tcp domain - DNS enumeration
_Zone transfers and open resolvers leak internal names and enable abuse._
- Attempt a zone transfer and enumerate records (replace the domain).
  - `dnsrecon -n 192.168.56.104 -d <domain>`
  - `dig axfr @192.168.56.104 <domain>`

#### 53/udp domain - DNS enumeration
_Zone transfers and open resolvers leak internal names and enable abuse._
- Attempt a zone transfer and enumerate records (replace the domain).
  - `dnsrecon -n 192.168.56.104 -d <domain>`
  - `dig axfr @192.168.56.104 <domain>`

#### 80/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.104:80 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.104:80 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.104:80 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.104:80 ; nikto -h http://192.168.56.104:80`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 111/tcp rpcbind - RPC / portmapper enumeration
_Maps RPC programs (NFS, NIS, …) that reveal further services to attack._
- Query the portmapper for registered programs.
  - `rpcinfo -p 192.168.56.104`

#### 137/udp netbios-ns - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.104 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.104`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p137 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.104`
  - `searchsploit samba <version>`

#### 139/tcp netbios-ssn - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.104 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.104`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p139 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.104`
  - `searchsploit samba <version>`

#### 445/tcp netbios-ssn - SMB enumeration
_Shares, users and OS info often leak without creds; old SMB is directly exploitable._
- Enumerate shares/users/policy over a null or guest session first.
  - `nxc smb 192.168.56.104 -u '' -p '' --shares --users --pass-pol`
  - `enum4linux-ng -A 192.168.56.104`
- Check for the classic SMB RCEs on legacy stacks.
  - `nmap -p445 --script smb-vuln-ms17-010,smb-vuln-cve-2017-7494 192.168.56.104`
  - `searchsploit samba <version>`

#### 512/tcp exec - Berkeley r-services
_rsh/rlogin/rexec trust .rhosts - a '+ +' entry grants passwordless access._
- Try rlogin as common users; check for trust.
  - `rlogin -l root 192.168.56.104 ; rsh 192.168.56.104 id`

#### 513/tcp login - Berkeley r-services
_rsh/rlogin/rexec trust .rhosts - a '+ +' entry grants passwordless access._
- Try rlogin as common users; check for trust.
  - `rlogin -l root 192.168.56.104 ; rsh 192.168.56.104 id`

#### 514/tcp shell - Berkeley r-services
_rsh/rlogin/rexec trust .rhosts - a '+ +' entry grants passwordless access._
- Try rlogin as common users; check for trust.
  - `rlogin -l root 192.168.56.104 ; rsh 192.168.56.104 id`

#### 1099/tcp java-rmi
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 1524/tcp bindshell
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 2049/tcp nfs - NFS enumeration
_World-readable/writable exports let you read or plant files, sometimes as root._
- List exports, then mount and inspect.
  - `mount -t nfs 192.168.56.104:/<export> /mnt/nfs -o nolock`
  - `showmount -e 192.168.56.104`

#### 2121/tcp ftp - FTP enumeration
_Often allows anonymous access or runs a backdoored daemon._
- Check anonymous access and the banner/version.
  - `nmap -p2121 --script ftp-anon,ftp-syst 192.168.56.104`
  - `ftp 192.168.56.104 2121`

#### 3306/tcp mysql - MySQL enumeration
_Blank/default root passwords and remote access expose the whole database._
- Probe empty/default credentials and server info.
  - `nmap -p3306 --script mysql-info,mysql-empty-password 192.168.56.104`
  - `mysql -h 192.168.56.104 -P 3306 -u root`

#### 3632/tcp distccd
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 5432/tcp postgresql - PostgreSQL enumeration
_Default postgres/postgres and trust auth are common; RCE via COPY/large objects once in._
- Try the default account and enumerate databases.
  - `psql -h 192.168.56.104 -p 5432 -U postgres`
  - `msfconsole -q -x 'use auxiliary/scanner/postgres/postgres_login'`

#### 5900/tcp vnc - VNC enumeration
_Frequently exposed with no/weak auth, giving a full interactive desktop._
- Check the auth type, then connect.
  - `nmap -p5900 --script vnc-info,realvnc-auth-bypass 192.168.56.104`
  - `vncviewer 192.168.56.104::5900`

#### 6000/tcp X11
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 6667/tcp irc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 6697/tcp irc
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 8009/tcp ajp13
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 8180/tcp http - Web enumeration
_Largest attack surface - hidden content, tech stack and app bugs lead to footholds._
- Content discovery (directories, files, backups).
  - `feroxbuster -u http://192.168.56.104:8180 -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt`
  - `gobuster dir -u http://192.168.56.104:8180 -w /usr/share/wordlists/dirb/common.txt -x php,txt,html,bak`
- Fingerprint the stack, scan known issues, then look up the version.
  - `nuclei -u http://192.168.56.104:8180 -tags exposure,misconfig,cve`
  - `whatweb http://192.168.56.104:8180 ; nikto -h http://192.168.56.104:8180`
  - `searchsploit <product> <version>`
- Always read robots.txt, sitemap.xml, page source and response headers for leads.

#### 8787/tcp drb
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 38021/tcp status
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 43475/tcp mountd - NFS enumeration
_World-readable/writable exports let you read or plant files, sometimes as root._
- List exports, then mount and inspect.
  - `mount -t nfs 192.168.56.104:/<export> /mnt/nfs -o nolock`
  - `showmount -e 192.168.56.104`

#### 57741/tcp nlockmgr
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

#### 58870/tcp java-rmi
- No service playbook entry; fingerprint it and look up the version (`searchsploit`, vendor advisories).

---
_Generated by IcePick. Authorised testing only._