"""v0.5.1: external-tool verification adapters (parsing/verdict/gating)."""
import json

from icepick import tools


def test_web_url_scheme():
    assert tools.web_url("h", 3000, "ppp") == "http://h:3000/"
    assert tools.web_url("h", 443, "https") == "https://h:443/"
    assert tools.web_url("h", 8443, "unknown") == "https://h:8443/"


def test_select_adapters_gates_active_and_surface(monkeypatch):
    monkeypatch.setattr(tools._Base, "available", lambda self: True)
    # http service, no confirm -> nuclei + content discovery (safe), not sqlmap.
    ids = {a.id for a in tools.select_adapters("http", 80, confirm=False)}
    assert "nuclei" in ids and "content_discovery" in ids
    assert "sqlmap" not in ids                       # active
    assert "sslscan" not in ids                      # not a TLS service
    assert "sqlmap" in {a.id for a in tools.select_adapters("http", 80, confirm=True)}
    assert "sslscan" in {a.id for a in tools.select_adapters("https", 443, False)}
    # ssh is not web -> nothing web applies
    assert tools.select_adapters("ssh", 22, confirm=True) == []


def test_missing_adapters_reports_uninstalled(monkeypatch):
    monkeypatch.setattr(tools._Base, "available", lambda self: False)
    miss = tools.missing_adapters("http", 80, confirm=False)
    assert "nuclei" in miss


def test_nuclei_parse_confirms_on_hits(monkeypatch):
    out = "\n".join([
        json.dumps({"template-id": "apache-version", "info": {"severity": "info"},
                    "matched-at": "http://h/"}),
        json.dumps({"template-id": "cors-misconfig", "info": {"severity": "medium"},
                    "matched-at": "http://h/api"}),
        "not-json-noise",
    ])
    monkeypatch.setattr(tools, "_run", lambda *a, **k: (out, "", 0))
    r = tools.NucleiAdapter().run("h", 80, "http", 5)
    assert r["verdict"] == "confirmed"
    assert "cors-misconfig" in r["output"]
    # empty output -> inconclusive
    monkeypatch.setattr(tools, "_run", lambda *a, **k: ("", "", 0))
    assert tools.NucleiAdapter().run("h", 80, "http", 5)["verdict"] == "inconclusive"


def test_content_discovery_confirms_on_sensitive(monkeypatch):
    out = "\n".join([
        json.dumps({"type": "response", "url": "http://h/ftp/coupons_2013.md.bak",
                    "status": 200}),
        json.dumps({"type": "response", "url": "http://h/robots.txt", "status": 200}),
    ])
    monkeypatch.setattr(tools, "_run", lambda *a, **k: (out, "", 0))
    monkeypatch.setattr(tools.ContentDiscoveryAdapter, "tool", "feroxbuster")
    r = tools.ContentDiscoveryAdapter().run("h", 80, "http", 5)
    assert r["verdict"] == "confirmed"                # .bak is sensitive
    assert "coupons_2013.md.bak" in r["output"]


def test_content_discovery_ignores_protected_and_empty(monkeypatch):
    out = "\n".join([
        json.dumps({"type": "response", "url": "http://h/phpMyAdmin/phpinfo.php",
                    "status": 200, "content_length": 0}),        # empty -> nothing
        json.dumps({"type": "response", "url": "http://h/.git/config",
                    "status": 403, "content_length": 300}),      # access-controlled
    ])
    monkeypatch.setattr(tools, "_run", lambda *a, **k: (out, "", 0))
    monkeypatch.setattr(tools.ContentDiscoveryAdapter, "tool", "feroxbuster")
    r = tools.ContentDiscoveryAdapter().run("h", 80, "http", 5)
    assert r["verdict"] == "inconclusive"


def test_sqlmap_confirms_on_vulnerable(monkeypatch):
    out = ("sqlmap identified the following injection point\n"
           "Parameter: q (GET)\n    Type: boolean-based blind")
    monkeypatch.setattr(tools, "_run", lambda *a, **k: (out, "", 0))
    r = tools.SqlmapAdapter().run("h", 80, "http", 5)
    assert r["verdict"] == "confirmed" and r["active"]
    monkeypatch.setattr(tools, "_run", lambda *a, **k: ("all tested, not injectable", "", 0))
    assert tools.SqlmapAdapter().run("h", 80, "http", 5)["verdict"] == "inconclusive"


def test_gentle_throttles_web_tools(monkeypatch):
    seen = {}

    def fake(argv, *a, **k):
        seen["argv"] = argv
        return "", "", 0
    monkeypatch.setattr(tools, "_run", fake)
    monkeypatch.setattr(tools.ContentDiscoveryAdapter, "tool", "feroxbuster")
    tools.ContentDiscoveryAdapter().run("h", 80, "http", 5, gentle=True)
    assert "4" in seen["argv"] and "--rate-limit" in seen["argv"]
    assert "-k" in seen["argv"]            # accept self-signed HTTPS certs
    tools.NucleiAdapter().run("h", 80, "http", 5, gentle=True)
    assert "20" in seen["argv"]            # rate-limit lowered from 150


def test_new_adapters_apply_to_their_services(monkeypatch):
    monkeypatch.setattr(tools._Base, "available", lambda self: True)
    ids = {a.id for a in tools.select_adapters("netbios-ssn", 445, confirm=False)}
    assert "enum4linux" in ids
    assert "dns_recon" in {a.id for a in tools.select_adapters("domain", 53, False)}
    # enum4linux/dns are safe (not active) and must not apply to a web port
    assert "enum4linux" not in {a.id for a in tools.select_adapters("http", 80, True)}


def test_sslscan_supersedes_native_tls(monkeypatch):
    monkeypatch.setattr(tools._Base, "available", lambda self: True)
    ids = {a.id for a in tools.select_adapters("https", 443, confirm=False)}
    assert "sslscan" in ids and "tls_native" not in ids
    # sslscan absent -> native fallback runs
    monkeypatch.setattr(tools._Base, "available",
                        lambda self: self.id != "sslscan")
    ids = {a.id for a in tools.select_adapters("https", 443, confirm=False)}
    assert "tls_native" in ids and "sslscan" not in ids


def test_winrm_ports_skip_webapp_adapters(monkeypatch):
    monkeypatch.setattr(tools._Base, "available", lambda self: True)
    for port in (5985, 5986, 47001):
        svc = "https" if port == 5986 else "http"
        ids = {a.id for a in tools.select_adapters(svc, port, confirm=True)}
        assert ids.isdisjoint({"content_discovery", "sqlmap", "screenshot"})
        assert "nuclei" in ids  # real signal still runs
    # a genuine web port still gets the web-app adapters
    ids = {a.id for a in tools.select_adapters("http", 80, confirm=True)}
    assert "content_discovery" in ids and "sqlmap" in ids


def test_screenshots_disabled_by_env(monkeypatch):
    monkeypatch.setenv("ICEPICK_NO_SCREENSHOTS", "1")
    assert tools.ScreenshotAdapter().available() is False


def test_dns_recon_confirms_on_recursion(monkeypatch):
    """Actually resolving the external name -> confirmed open recursion."""
    resolved = (";; ->>HEADER<<- opcode: QUERY, status: NOERROR\n"
                ";; flags: qr rd ra; QUERY: 1, ANSWER: 1\n"
                ";; ANSWER SECTION:\nexample.com. 300 IN A 93.184.216.34")
    monkeypatch.setattr(tools, "_run",
                        lambda argv, timeout, **kw: (resolved if "+recurse" in argv else "", "", 0))
    res = tools.DnsReconAdapter().run("10.0.0.1", 53, "domain", 2.0)
    assert res["verdict"] == "confirmed"
    assert "open recursion confirmed" in res["output"]
    # RA advertised but the query is REFUSED (hardened allow-list) -> not open.
    refused = (";; ->>HEADER<<- opcode: QUERY, status: REFUSED\n"
               ";; flags: qr rd ra; QUERY: 1, ANSWER: 0")
    monkeypatch.setattr(tools, "_run",
                        lambda argv, timeout, **kw: (refused if "+recurse" in argv else "", "", 0))
    assert tools.DnsReconAdapter().run("10.0.0.1", 53, "domain", 2.0)["verdict"] \
        == "inconclusive"
    # No RA flag and no zone transfer -> inconclusive.
    monkeypatch.setattr(tools, "_run", lambda argv, timeout, **kw: ("", "", 0))
    assert tools.DnsReconAdapter().run("10.0.0.1", 53, "domain", 2.0)["verdict"] \
        == "inconclusive"


def test_enum4linux_parse(tmp_path):
    import json as _json
    jf = tmp_path / "e4l.json"
    jf.write_text(_json.dumps({"shares": {"tmp": {}, "IPC$": {}},
                               "users": {"msfadmin": {}},
                               "os_info": {"OS": "Unix (Samba 3.0.20)"}}))
    shares, users, os_info, accounts = tools._parse_enum4linux_json(str(jf))
    assert shares == ["IPC$", "tmp"] and users == ["msfadmin"]
    assert "Samba" in os_info
    assert accounts == [{"username": "msfadmin", "domain": "", "flags": [],
                         "rid": None}]
    # Missing/garbage file -> empty, never raises.
    assert tools._parse_enum4linux_json(str(tmp_path / "nope.json")) == ([], [], "", [])


def test_enum4linux_resolves_rids_to_usernames(tmp_path):
    """AD RID-cycling keys users by RID with the name inside — resolve it (the
    v0.7 bug was showing bare RIDs), keep the RID, and split a DOMAIN\\ prefix."""
    import json as _json
    jf = tmp_path / "ad.json"
    jf.write_text(_json.dumps({
        "domain": "SEVENKINGDOMS",
        "users": {
            "1114": {"username": "brandon.stark"},
            "500": {"username": "SEVENKINGDOMS\\administrator"},
        }}))
    shares, users, os_info, accounts = tools._parse_enum4linux_json(str(jf))
    assert users == ["administrator", "brandon.stark"]           # names, not RIDs
    by_name = {a["username"]: a for a in accounts}
    assert by_name["brandon.stark"]["rid"] == "1114"
    assert by_name["brandon.stark"]["domain"] == "SEVENKINGDOMS"
    assert by_name["administrator"]["domain"] == "SEVENKINGDOMS"  # from the prefix


def test_enum4linux_adapter_feeds_identity(tmp_path, monkeypatch):
    """The adapter attaches an `identity` block the model consumes."""
    import json as _json
    jf = tmp_path / "e.json"
    jf.write_text(_json.dumps({"domain": "NORTH",
                               "users": {"1104": {"username": "hodor"}}}))

    import types
    monkeypatch.setattr(tools, "_run", lambda argv, timeout, stdin=None: ("", "", 0))
    monkeypatch.setattr("tempfile.NamedTemporaryFile",
                        lambda *a, **k: types.SimpleNamespace(
                            name=str(jf), close=lambda: None))
    res = tools.Enum4linuxAdapter().run("10.0.0.1", 445, "microsoft-ds", 30)
    ident = res["identity"]
    assert ident["domain"] == "NORTH"
    assert ident["accounts"][0]["username"] == "hodor"


def test_content_discovery_merges_seclists(monkeypatch, tmp_path):
    wl = tmp_path / "common.txt"
    wl.write_text("adminpanel\nsecret-dir\nrobots.txt\n")   # robots dup with curated
    monkeypatch.setattr(tools, "_SECLISTS_DIRS", (str(wl),))
    path = tools.ContentDiscoveryAdapter()._wordlist(gentle=False)
    words = open(path).read().splitlines()
    assert "adminpanel" in words and "secret-dir" in words
    assert words.count("robots.txt") == 1                   # deduped
    # gentle skips the big list
    gpath = tools.ContentDiscoveryAdapter()._wordlist(gentle=True)
    assert "adminpanel" not in open(gpath).read()


def test_sslscan_confirms_on_weak(monkeypatch):
    out = "SSLv3   enabled\nTLSv1.2  enabled\nCertificate expired"
    monkeypatch.setattr(tools, "_run", lambda *a, **k: (out, "", 0))
    r = tools.SslscanAdapter().run("h", 443, "https", 5)
    assert r["verdict"] == "confirmed"
    assert any("sslv3" in d.lower() for d in r["detail"])


def test_edb_term_reduces_to_major_minor():
    assert tools._edb_term("vsftpd", "2.3.4") == "vsftpd 2.3"
    assert tools._edb_term("ProFTPD", "1.3") == "ProFTPD 1.3"
    assert tools._edb_term("Foo", "") == "Foo"


def test_searchsploit_parses_hits_and_term(monkeypatch):
    blob = ('{"RESULTS_EXPLOIT":[{"Title":"vsftpd 2.3.4 Backdoor Command Execution",'
            '"EDB-ID":"17491","Path":"/x"}]}')
    monkeypatch.setattr(tools, "_run", lambda *a, **k: (blob, "", 0))
    r = tools.searchsploit("vsftpd", "2.3.4")
    assert r["hits"][0]["id"] == "17491"
    assert r["argv"][-1] == "vsftpd 2.3"          # searched by major.minor


def test_smb_entries_filters_headers_and_totals():
    out = ("Domain=[WORKGROUP] OS=[Unix]\n"
           "  .                                   D        0  Mon\n"
           "  ..                                  D        0  Mon\n"
           "  passwords.txt                       N      123  Mon\n"
           "  secret                              D        0  Mon\n"
           "\t\t50000 blocks of size 1024. 20000 blocks available")
    e = tools._smb_entries(out)
    assert "passwords.txt" in e and "secret" in e
    assert "." not in e and ".." not in e
    assert not any("blocks of size" in x for x in e)


def test_smb_spider_lists_readable_shares(monkeypatch):
    def fake_run(argv, timeout, stdin=None):
        if "-L" in argv:
            return ("Disk|tmp|temp\nDisk|IPC$|ipc\nDisk|opt|\n", "", 0)
        if argv[1].endswith("/tmp"):
            return ("  loot.txt  N  10  Mon\n", "", 0)
        if argv[1].endswith("/opt"):
            return ("NT_STATUS_ACCESS_DENIED", "", 1)
        return ("", "", 0)
    monkeypatch.setattr(tools, "_run", fake_run)
    r = tools.smb_spider("h")
    assert "tmp" in r["readable"] and "loot.txt" in r["readable"]["tmp"]
    assert "opt" not in r["readable"]          # access denied
    assert "IPC$" not in r["shares"]           # admin share filtered


def test_screenshot_adapter_applies_to_web_only():
    a = next(x for x in tools.ADAPTERS if x.id == "screenshot")
    assert a.applies("http", 80) and a.applies("unknown", 8080)
    assert not a.applies("ssh", 22)


def test_screenshot_adapter_returns_png_bytes(monkeypatch):
    monkeypatch.setattr(tools, "_browser", lambda: "/usr/bin/chromium")

    def fake_run(argv, timeout, stdin=None):
        path = next(a.split("=", 1)[1] for a in argv if a.startswith("--screenshot="))
        with open(path, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n")
        return ("", "", 0)

    monkeypatch.setattr(tools, "_run", fake_run)
    a = next(x for x in tools.ADAPTERS if x.id == "screenshot")
    r = a.run("h", 80, "http", 30)
    assert isinstance(r["raw"], bytes) and r["raw"].startswith(b"\x89PNG")
    assert r["ext"] == "png" and r["verdict"] == "inconclusive"


def test_mysql_databases_parses(monkeypatch):
    monkeypatch.setattr(tools, "_run",
                        lambda a, t, stdin=None: ("information_schema\ndvwa\nmysql\n", "", 0))
    r = tools.mysql_databases("h")
    assert r["dbs"] == ["information_schema", "dvwa", "mysql"]
    assert "--skip-ssl" in r["argv"]


def test_postgres_databases_parses(monkeypatch):
    monkeypatch.setattr(tools, "_run", lambda a, t, stdin=None: ("postgres\napp\n", "", 0))
    r = tools.postgres_databases("h")
    assert r["dbs"] == ["postgres", "app"]
    assert any(a.startswith("postgresql://postgres:postgres@h") for a in r["argv"])


def test_db_databases_empty_on_error(monkeypatch):
    monkeypatch.setattr(tools, "_run", lambda a, t, stdin=None: ("", "connection refused", 1))
    assert tools.mysql_databases("h")["dbs"] == []


def test_mongodb_request_is_well_framed():
    import struct
    req = tools._mongo_request()
    # messageLength header matches the actual bytes, opCode is OP_MSG (2013).
    length, _reqid, _respto, opcode = struct.unpack("<iiii", req[:16])
    assert length == len(req) and opcode == 2013


def test_mongodb_classify_verdicts():
    assert tools._mongo_classify(b"")[0] == "inconclusive"            # no reply
    assert tools._mongo_classify(b"x" * 16 + b"...databases...totalSize...")[0] \
        == "confirmed"                                               # listed dbs, no auth
    assert tools._mongo_classify(b"x" * 16 + b"command requires authentication")[0] \
        == "inconclusive"                                           # auth enforced
    assert tools._mongo_classify(b"x" * 16 + b"not authorized on admin")[0] \
        == "inconclusive"


def test_default_creds_adapter_gating_and_scope(monkeypatch):
    a = next(x for x in tools.ADAPTERS if x.id == "default_creds")
    assert a.active                                  # login attempts -> --confirm only
    assert a.applies("ms-sql-s", 1433) and a.applies("x", 1433)
    # lockout-prone domain protocols are deliberately out of scope for the sweep
    assert not a.applies("microsoft-ds", 445)
    assert not a.applies("ldap", 389)
    # active: gated out without confirm; selected with confirm (when nxc present)
    monkeypatch.setattr(tools._Base, "available", lambda self: True)
    assert "default_creds" not in {x.id for x in tools.select_adapters("ms-sql-s", 1433, False)}
    assert "default_creds" in {x.id for x in tools.select_adapters("ms-sql-s", 1433, True)}


def test_default_creds_confirms_on_nxc_hit(monkeypatch):
    calls = []

    def fake(argv, timeout, stdin=None):
        calls.append(argv)
        pw = argv[argv.index("-p") + 1]
        if pw == "P@ssw0rd":   # pretend this default works
            return ("MSSQL 10.0.0.1 1433 HOST [+] dom\\sa:P@ssw0rd (Pwn3d!)", "", 0)
        return ("MSSQL 10.0.0.1 1433 HOST [-] dom\\sa:" + pw, "", 0)

    monkeypatch.setattr(tools, "_run", fake)
    a = next(x for x in tools.ADAPTERS if x.id == "default_creds")
    r = a.run("10.0.0.1", 1433, "ms-sql-s", 60)
    assert r["verdict"] == "confirmed" and r["active"]
    assert "P@ssw0rd" in r["output"] and "admin" in r["output"]
    # stops at the first hit, doesn't try the remaining creds
    assert len(calls) == 5                       # sa:"" , sa, password, Password1, P@ssw0rd
    # all-fail -> inconclusive
    monkeypatch.setattr(tools, "_run", lambda a, t, stdin=None: ("[-] nope", "", 0))
    assert a.run("10.0.0.1", 1433, "ms-sql-s", 60)["verdict"] == "inconclusive"


def test_mongodb_adapter_applies_and_native():
    a = next(x for x in tools.ADAPTERS if x.id == "mongodb_unauth")
    assert a.available() and not a.active          # no external tool, safe/default
    assert a.applies("mongodb", 27017) and a.applies("x", 27018)
    assert not a.applies("http", 80)


def test_elasticsearch_classify_verdicts():
    banner = ('{"name":"n1","cluster_name":"es","version":{"number":"7.10.0"},'
              '"tagline":"You Know, for Search"}')
    assert tools._elastic_classify(200, banner)[0] == "confirmed"
    assert tools._elastic_classify(401, "")[0] == "inconclusive"   # auth enforced
    assert tools._elastic_classify(0, "")[0] == "inconclusive"     # unreachable


def test_elasticsearch_adapter_applies_and_confirms_end_to_end():
    import http.server
    import threading
    a = next(x for x in tools.ADAPTERS if x.id == "elasticsearch_unauth")
    assert a.available() and not a.active          # no external tool, safe/default
    assert a.applies("wap-wsp", 9200) and a.applies("elasticsearch", 12345)
    assert not a.applies("http", 80)

    banner = (b'{"name":"n1","cluster_name":"es","version":{"number":"7.10.0"},'
              b'"tagline":"You Know, for Search"}')

    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(banner)

        def log_message(self, *a):  # silence
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.handle_request, daemon=True).start()
    try:
        res = a.run("127.0.0.1", srv.server_address[1], "wap-wsp", timeout=5)
    finally:
        srv.server_close()
    assert res["verdict"] == "confirmed" and "unauthenticated" in res["output"]


_P = "SMB   10.10.0.5   445   BRAVOS   "       # per-line host/port/netbios prefix
_NXC_SMB = (
    _P + "[*] Windows Server 2019 Build 17763 x64 (name:BRAVOS) "
    "(domain:north.sevenkingdoms.local) (signing:False) (SMBv1:True) (Null Auth:True)\n"
) + """\
SMB   10.10.0.5   445   BRAVOS   [+] north.sevenkingdoms.local\\:
SMB   10.10.0.5   445   BRAVOS   [*] Enumerated shares
SMB   10.10.0.5   445   BRAVOS   Share           Permissions     Remark
SMB   10.10.0.5   445   BRAVOS   -----           -----------     ------
SMB   10.10.0.5   445   BRAVOS   ADMIN$                          Remote Admin
SMB   10.10.0.5   445   BRAVOS   IPC$            READ            Remote IPC
SMB   10.10.0.5   445   BRAVOS   netlogon        READ            Logon server share
SMB   10.10.0.5   445   BRAVOS   [*] Enumerated domain user(s)
SMB   10.10.0.5   445   BRAVOS   north.sevenkingdoms.local\\robb.stark      (description)
SMB   10.10.0.5   445   BRAVOS   north.sevenkingdoms.local\\jon.snow
"""


def test_parse_nxc_smb_extracts_banner_shares_users():
    from icepick.tools import _parse_nxc_smb
    p = _parse_nxc_smb(_NXC_SMB)
    assert p["name"] == "BRAVOS" and p["domain"] == "north.sevenkingdoms.local"
    assert p["signing"] is False and p["smbv1"] is True and p["null_auth"] is True
    assert p["os"] == "Windows Server 2019 Build 17763 x64"
    assert "ADMIN$" in p["shares"] and "netlogon" in p["shares"]
    assert "Share" not in p["shares"] and "-----" not in p["shares"]
    assert p["users"] == ["north.sevenkingdoms.local\\robb.stark",
                          "north.sevenkingdoms.local\\jon.snow"]


def test_netexec_smb_adapter_applies_and_passive():
    from icepick.tools import NetexecSmbAdapter
    a = NetexecSmbAdapter()
    assert a.applies("microsoft-ds", 445) and a.applies("netbios-ssn", 139)
    assert a.active is False            # null-session read-only, runs without --confirm


def test_searchsploit_relevance_filter():
    from icepick.tools import _primary_token, _relevant_hit
    assert _primary_token("NTP v3") == "NTP"
    assert _primary_token("Apache httpd") == "Apache"
    assert _primary_token("ISC BIND") == "BIND"
    # the real FP class: 'NTP' must not match NNTP / unrelated rows
    assert not _relevant_hit("Blat 2.7.6 SMTP / NNTP Mailer - Overflow", "NTP")
    assert not _relevant_hit("Adobe Flash Player 23 - Memory Corruption", "NTP")
    assert _relevant_hit("NTP daemon 4.2.6 - Buffer Overflow", "NTP")
    assert _relevant_hit("Apache 2.2.8 - mod_isapi Dangling Pointer", "Apache")


def test_searchsploit_drops_substring_false_positives(monkeypatch):
    import json as _json
    results = {"RESULTS_EXPLOIT": [
        {"Title": "Blat 2.7.6 SMTP / NNTP Mailer - Overflow", "EDB-ID": "1", "Path": "a"},
        {"Title": "Adobe Flash Player 23 - Corruption", "EDB-ID": "2", "Path": "b"},
        {"Title": "NTP daemon 4.2.6 - Buffer Overflow", "EDB-ID": "3", "Path": "c"},
    ]}
    monkeypatch.setattr(tools, "_run", lambda *a, **k: (_json.dumps(results), "", 0))
    hits = tools.searchsploit("NTP", "v3")["hits"]
    assert [h["id"] for h in hits] == ["3"]      # only the real NTP row survives


def test_version_relevant_drops_other_major():
    assert not tools._version_relevant("Apache Tomcat mod_jk 1.2.20 - Overflow", "2")
    assert tools._version_relevant("Apache 2.2.8 - mod_isapi Dangling Pointer", "2")
    assert tools._version_relevant("Apache - generic exploit (no version)", "2")


def test_searchsploit_drops_wrong_version_and_keeps_type(monkeypatch):
    import json as _json
    results = {"RESULTS_EXPLOIT": [
        {"Title": "Apache Tomcat mod_jk 1.2.20 - Overflow", "EDB-ID": "1",
         "Path": "a", "Type": "remote"},                       # wrong product/major
        {"Title": "Apache 2.2.8 - mod_isapi", "EDB-ID": "2", "Path": "b",
         "Type": "dos"},                                       # right major
    ]}
    monkeypatch.setattr(tools, "_run", lambda *a, **k: (_json.dumps(results), "", 0))
    hits = tools.searchsploit("Apache httpd", "2.2.8")["hits"]
    assert [h["id"] for h in hits] == ["2"]
    assert hits[0]["type"] == "dos"


def test_mysql_hashes_strips_star_prefix(monkeypatch):
    monkeypatch.setattr(tools, "_run",
                        lambda *a, **k: ("root:*ABC123\ndebian-sys-maint:*DEF456\n", "", 0))
    r = tools.mysql_hashes("10.0.0.1")
    assert r["users"] == ["root", "debian-sys-maint"]
    assert r["hashes"] == ["ABC123", "DEF456"]   # '*' stripped for hashcat -m 300


def test_postgres_hashes_emits_hashcat_m12(monkeypatch):
    monkeypatch.setattr(tools, "_run",
                        lambda *a, **k: ("md5deadbeef:postgres\nscram:alice\n", "", 0))
    r = tools.postgres_hashes("10.0.0.1")
    assert r["hashes"] == ["deadbeef:postgres"]   # <hash>:user (md5 prefix stripped); scram skipped
    assert r["users"] == ["postgres"]
