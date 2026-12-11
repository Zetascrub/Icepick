"""v0.4 Neon Mirage: native web recon probing, web findings, engine wiring."""
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from icepick import engine, webrecon
from icepick.config import AssessmentConfig, Scope
from icepick.contract import Dependency, ModuleContext, ModuleResult
from icepick.engine import run_assessment, run_web_recon
from icepick.findings import _web_findings
from icepick.model import Asset, Execution, ScanResult, Service


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def do_GET(self):
        existing = {"/", "/robots.txt", "/phpMyAdmin/", "/server-status"}
        if self.path not in existing:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Server", "Apache/2.2.8 (Ubuntu)")
        self.send_header("X-Powered-By", "PHP/5.2.4")
        self.send_header("X-Content-Type-Options", "nosniff")  # one present
        self.send_header("Set-Cookie", "PHPSESSID=abc; path=/")
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(b"<html><head><title>Damn Vulnerable Web App</title></head></html>")

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, POST, PUT, DELETE, OPTIONS, PROPFIND")
        self.end_headers()


@pytest.fixture
def web_server():
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()


# ---- real probe against a local server -----------------------------------

def test_recon_service_fingerprints_live_server(web_server):
    web = webrecon.recon_service("127.0.0.1", web_server, "http", timeout=3)
    assert web["reachable"] and web["status"] == 200
    assert web["title"] == "Damn Vulnerable Web App"
    assert "Apache/2.2.8" in web["server"]
    assert "PHP" in web["tech"] and "Apache" in web["tech"]
    # HSTS skipped over http; CSP/X-Frame etc. reported missing, nosniff present.
    assert "X-Content-Type-Options" in web["security_headers"]["present"]
    assert "CSP" in web["security_headers"]["missing"]
    assert "HSTS" not in web["security_headers"]["missing"]
    assert "PUT" in web["methods"]["dangerous"]
    assert "PROPFIND" in web["methods"]["dangerous"]
    found = {p["path"] for p in web["paths"]}
    assert "/robots.txt" in found and "/phpMyAdmin/" in found
    assert "/.env" not in found  # 404 -> not reported


def test_path_is_distinct_catches_soft_404():
    # SPA baseline: 200 with a fixed-size body.
    assert not webrecon.path_is_distinct(200, b"x" * 500, 200, 500)   # same -> noise
    assert webrecon.path_is_distinct(500, b"", 200, 500)             # status differs
    assert webrecon.path_is_distinct(200, b"x" * 5000, 200, 500)     # body differs
    assert not webrecon.path_is_distinct(404, b"", 200, 500)         # 404 absent
    # Well-behaved server (baseline 404): any 200 is real.
    assert webrecon.path_is_distinct(200, b"page", 404, 0)


class _SpaHandler(BaseHTTPRequestHandler):
    """Angular-style catch-all: 200 + identical index for every path."""

    INDEX = b"<html><head><title>OWASP Juice Shop</title></head><body>app</body></html>"

    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/ftp/":           # a genuinely distinct, longer page
            body = b"<html><title>ftp</title>" + b"<a>file</a>" * 200 + b"</html>"
        else:
            body = self.INDEX
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def spa_server():
    srv = HTTPServer(("127.0.0.1", 0), _SpaHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()


def test_recon_service_suppresses_spa_false_positives(spa_server):
    web = webrecon.recon_service("127.0.0.1", spa_server, "http", timeout=3)
    found = {p["path"] for p in web["paths"]}
    assert "/.env" not in found and "/phpMyAdmin/" not in found  # catch-all 200s
    assert "/ftp/" in found                                      # distinct body
    assert web["path_baseline"]["status"] == 200


def test_recon_service_unreachable_marks_down():
    web = webrecon.recon_service("127.0.0.1", 1, "http", timeout=0.5)
    assert web == {"url": "http://127.0.0.1:1/", "reachable": False}


# ---- pure parsing ----------------------------------------------------------

def test_dangerous_methods_filters_safe():
    assert webrecon.dangerous_methods("GET, POST, PUT, PROPFIND") == ["PROPFIND", "PUT"]
    assert webrecon.dangerous_methods(None) == []


def test_analyze_headers_hsts_only_over_tls():
    assert "HSTS" not in webrecon.analyze_headers({}, use_tls=False)["missing"]
    assert "HSTS" in webrecon.analyze_headers({}, use_tls=True)["missing"]


def test_detect_tech_recognises_spa_frameworks():
    assert "Angular" in webrecon.detect_tech({}, b"<html><app-root></app-root></html>")
    assert "Express/Node.js" in webrecon.detect_tech({"x-powered-by": "Express"}, b"")


def test_is_web_service_gates_on_common_ports():
    # nmap mislabels Node/Express as "ppp"; the port makes it a candidate anyway.
    assert webrecon.is_web_service("ppp", 3000)
    assert webrecon.is_web_service("http", 49152)
    assert not webrecon.is_web_service("ssh", 22)


def test_record_web_run_relabels_mislabelled_service(tmp_path):
    from icepick.store import AssessmentStore, obs_key
    from icepick.workspace import Workspace
    ws = Workspace(str(tmp_path), "a1")
    store = AssessmentStore.create(ws, "x", {}, [])
    k = obs_key("h", "tcp", 3000)
    store.observations[k] = {"key": k, "asset": "h", "port": 3000, "protocol": "tcp",
                             "service": "ppp", "state": "open", "history": []}
    ex = Execution(id="web_recon-001", module="web_recon", tool="t", tool_version="0",
                   argv=[], started_at="t0", ended_at="t1", exit_code=0, status="completed")
    store.record_web_run("001", [(k, {"reachable": True, "url": "http://h:3000/"})], ex)
    assert store.observations[k]["service"] == "http"


# ---- web findings rules ----------------------------------------------------

def _obs_with_web(web):
    return {"asset": "h", "port": 80, "protocol": "tcp", "service": "http", "web": web}


def test_web_findings_cover_headers_methods_paths():
    obs = _obs_with_web({
        "reachable": True, "server": "Apache/2.2.8", "powered_by": None,
        "security_headers": {"present": [], "missing": ["CSP", "X-Frame-Options"]},
        "methods": {"dangerous": ["PUT", "PROPFIND"]},
        "paths": [{"path": "/phpMyAdmin/", "status": 200},
                  {"path": "/robots.txt", "status": 200}],
    })
    rules = {t[0]: t for t in _web_findings(obs)}
    assert "web.headers.missing" in rules
    assert "CSP" in rules["web.headers.missing"][6]           # detail lists headers
    assert rules["web.disclosure.version"][2] == "low"
    assert rules["web.method.put"][2] == "high"
    assert rules["web.method.webdav"][2] == "medium"          # PROPFIND -> webdav
    assert rules["web.exposure.adminapp"][3] == "phpMyAdmin interface exposed"
    assert "web.exposure.path" in rules                       # robots.txt -> default


def test_web_findings_demote_403_and_empty_200():
    obs = _obs_with_web({
        "reachable": True, "security_headers": {"missing": []},
        "paths": [
            {"path": "/server-status", "status": 403, "length": 200},  # protected
            {"path": "/.htaccess", "status": 403, "length": 150},       # protected
            {"path": "/phpinfo.php", "status": 200, "length": 0},       # empty -> drop
            {"path": "/phpMyAdmin/", "status": 200, "length": 4096},    # real
        ],
    })
    rules = {t[0]: t for t in _web_findings(obs)}
    assert "web.exposure.status" not in rules          # 403 is not "exposed"
    assert "web.exposure.phpinfo" not in rules         # empty 200 discloses nothing
    assert "web.exposure.adminapp" in rules            # served 200 still flagged
    prot = [t for t in _web_findings(obs) if t[0] == "web.path.protected"]
    assert len(prot) == 2 and all(t[2] == "informational" for t in prot)


def test_web_findings_skip_unreachable():
    assert list(_web_findings(_obs_with_web({"reachable": False}))) == []


def test_winrm_not_treated_as_web():
    from icepick import findings, webrecon
    assert webrecon.is_web_service("http", 5985) is False
    assert webrecon.is_winrm({"port": 47001, "product": ""})
    assert webrecon.is_winrm({"port": 80, "product": "Microsoft HTTPAPI httpd"})
    obs = [{"state": "open", "service": "http", "port": 5985, "asset": "h",
            "key": "h:5985", "product": "Microsoft HTTPAPI httpd", "version": "2.0"}]
    assert "cleartext.http" not in {f.rule_id for f in findings.build_findings(obs)}
    assert list(_web_findings({"asset": "h", "port": 80, "protocol": "tcp",
                               "service": "http"})) == []


# ---- engine wiring ---------------------------------------------------------

class _WebStub:
    """Returns a single http service on 127.0.0.1 at the live test port."""

    def __init__(self, port):
        self.port = port

    def dependencies(self):
        return [Dependency("nmap", present=True, version="7.94")]

    def run(self, ctx: ModuleContext) -> ModuleResult:
        result = ScanResult(assets=[Asset(address="127.0.0.1", services=[
            Service(port=self.port, protocol="tcp", name="http")])])
        ex = Execution(id=f"nmap_service_enum-{ctx.run_id}", module="nmap_service_enum",
                       tool="nmap", tool_version="7.94", argv=["nmap", "stub"],
                       started_at="t0", ended_at="t1", exit_code=0, status="completed")
        return ModuleResult(result=result, executions=[ex], status="completed")


def test_run_web_recon_enriches_and_finds(web_server, tmp_path, monkeypatch):
    monkeypatch.setitem(engine.REGISTRY, "enumerate_services",
                        lambda: _WebStub(web_server))
    cfg = AssessmentConfig(name="web", scope=Scope(targets=["127.0.0.1"]),
                           ports=str(web_server), output_dir=str(tmp_path))
    assessment = run_assessment(cfg)

    view = run_web_recon(assessment.output_dir)
    obs = next(o for o in view["observations"] if o["port"] == web_server)
    assert obs["web"]["reachable"] and obs["web"]["title"]
    rule_ids = {f["rule_id"] for f in view["findings"]}
    assert "web.method.put" in rule_ids
    assert "web.exposure.adminapp" in rule_ids
    assert any(r["kind"] == "web_recon" for r in view["runs"])


def test_run_web_recon_without_web_services(tmp_path, monkeypatch):
    monkeypatch.setitem(engine.REGISTRY, "enumerate_services", _SshStub)
    cfg = AssessmentConfig(name="noweb", scope=Scope(targets=["127.0.0.1"]),
                           ports="22", output_dir=str(tmp_path))
    assessment = run_assessment(cfg)
    with pytest.raises(engine.EngineError, match="No web services"):
        run_web_recon(assessment.output_dir)


class _SshStub:
    def dependencies(self):
        return [Dependency("nmap", present=True, version="7.94")]

    def run(self, ctx: ModuleContext) -> ModuleResult:
        result = ScanResult(assets=[Asset(address="127.0.0.1", services=[
            Service(port=22, protocol="tcp", name="ssh")])])
        ex = Execution(id=f"nmap_service_enum-{ctx.run_id}", module="nmap_service_enum",
                       tool="nmap", tool_version="7.94", argv=["nmap", "stub"],
                       started_at="t0", ended_at="t1", exit_code=0, status="completed")
        return ModuleResult(result=result, executions=[ex], status="completed")


def test_sniff_http_detects_scheme(monkeypatch):
    from icepick import webrecon
    # Answers plaintext -> http (non-TLS port tries plaintext first).
    monkeypatch.setattr(webrecon, "_request",
                        lambda h, p, tls, m, path, t: ((None if tls else 301), {}, b""))
    assert webrecon.sniff_http("h", 9091) == "http"
    # Silent port -> no scheme.
    monkeypatch.setattr(webrecon, "_request", lambda *a, **k: (None, {}, b""))
    assert webrecon.sniff_http("h", 10007) is None
    # TLS-only on a TLS port -> https (TLS tried first there).
    monkeypatch.setattr(webrecon, "_request",
                        lambda h, p, tls, m, path, t: ((200 if tls else None), {}, b""))
    assert webrecon.sniff_http("h", 8443) == "https"


def test_is_directory_listing():
    from icepick import webrecon
    assert webrecon.is_directory_listing(b"<html><title>Index of /ftp</title>")
    assert webrecon.is_directory_listing("<title>Directory listing for /files</title>")
    assert webrecon.is_directory_listing(b"<title>listing directory /ftp/</title>")  # serve-index
    assert webrecon.is_directory_listing(b'<a href="../">Parent Directory</a>')
    assert not webrecon.is_directory_listing(b"<title>OWASP Juice Shop</title>")
    assert not webrecon.is_directory_listing(None)


def test_exposure_findings_classified():
    from icepick import findings
    web = {"reachable": True, "security_headers": {"missing": []},
           "paths": [{"path": "/actuator/env", "status": 200, "length": 500},
                     {"path": "/api-docs", "status": 200, "length": 400}],
           "directory_listing": ["/ftp/"]}
    got = {f[0]: f[2] for f in findings._web_findings({"web": web})}
    assert got["web.exposure.actuator"] == "high"      # /actuator/env
    assert got["web.exposure.apidocs"] == "low"
    assert got["web.exposure.dirlisting"] == "medium"


def test_framework_paths_gated_by_tech():
    from icepick import webrecon
    assert "/wp-json/wp/v2/users" in webrecon.framework_paths(["WordPress"])
    assert "/web.config" in webrecon.framework_paths(["ASP.NET"])
    assert webrecon.framework_paths(["nginx"]) == []       # nothing extra for plain nginx


def test_framework_exposure_findings_classified():
    from icepick import findings
    web = {"reachable": True, "security_headers": {"missing": []},
           "paths": [{"path": "/wp-config.php.bak", "status": 200, "length": 9},
                     {"path": "/wp-json/wp/v2/users", "status": 200, "length": 9},
                     {"path": "/main.js.map", "status": 200, "length": 9}],
           "directory_listing": []}
    got = {f[0]: f[2] for f in findings._web_findings({"web": web})}
    assert got["web.exposure.secrets"] == "high"           # wp-config backup
    assert got["web.enum.users"] == "medium"               # REST user enum
    assert got["web.exposure.sourcemap"] == "low"


def test_has_injectable_surface():
    from icepick.webrecon import has_injectable_surface
    assert has_injectable_surface({"forms": True, "paths": []})
    assert has_injectable_surface({"forms": False,
                                   "paths": [{"path": "/search?q=1"}]})
    # static site: no form, no query parameter -> nothing for sqlmap to test
    assert not has_injectable_surface({"forms": False,
                                       "paths": [{"path": "/iisstart.png"}]})
    assert not has_injectable_surface({})
