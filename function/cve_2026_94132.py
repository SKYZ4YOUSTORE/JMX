# function/cve_2026_94132.py
"""
CVE-2026-94132 — AcyMailing Enterprise for Joomla < 11.1.0
Mailbox action (POP3): MIME attachments saved to media/com_acym/upload/
without extension validation — email to a monitored mailbox can drop an
executable PHP file into web root (CWE-434).

Nature of this function:
    This is a DETECTOR / VERIFIER, not an active uploader. The actual attack
    vector requires sending an email with a PHP attachment to the POP3 mailbox
    configured in AcyMailing -> Mailbox actions. That step is out of scope for
    an HTTP-only function.

    What this function does:
      1. Detect com_acym component + version (from manifest XML / CSS)
      2. Check whether /media/com_acym/upload/ is web-reachable
      3. Optionally scan that directory listing for existing dangerous files
      4. Optionally verify a known shell URL (if user already delivered one)

    success=True means: component present, version < fix, upload path exposed
    (or a verified shell URL was supplied and responded correctly).

Contract:
    exploit(target: str, **kwargs) -> dict
"""

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
from typing import Optional

try:
    import requests
    from requests.adapters import HTTPAdapter
    _HAS_REQUESTS = True
except ImportError:
    _HAS_REQUESTS = False

try:
    import urllib3
    urllib3.disable_warnings()
except Exception:
    pass


# ─── constants ───

VULN_ID   = "CVE-2026-94132"
VULN_NAME = "AcyMailing Enterprise mailbox attachment to web-root RCE"
DEFAULT_TIMEOUT = 25

COMPONENT       = "com_acym"
FIX_VERSION     = (11, 1, 0)
UPLOAD_WEB_PATH = "/media/com_acym/upload/"

MARKERS = (
    "com_acym",
    "acymailing",
    "media/com_acym",
)

VERSION_PATHS = (
    "/administrator/components/com_acym/acym.xml",
    "/administrator/components/com_acym/com_acym.xml",
    "/media/com_acym/css/acymailing.css",
)

DANGEROUS_EXT = (".php", ".phtml", ".phar", ".php5", ".php7", ".htm")

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


# ─── helpers ───

def _mk_session(timeout: int, proxy: Optional[str] = None):
    if not _HAS_REQUESTS:
        raise RuntimeError("requests library not installed")
    s = requests.Session()
    s.headers.update({"User-Agent": UA})
    adapter = HTTPAdapter(max_retries=0, pool_connections=25, pool_maxsize=25)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    if proxy:
        s.proxies.update({"http": proxy, "https": proxy})
    s.verify = False
    s.request_timeout = timeout
    return s


def _get(s, url: str, timeout: int, **kw):
    kw.setdefault("timeout", timeout)
    kw.setdefault("verify", False)
    kw.setdefault("allow_redirects", True)
    return s.get(url, **kw)


def _normalize_base(raw: str) -> Optional[str]:
    raw = (raw or "").strip()
    if not raw or raw.startswith("#"):
        return None
    if "://" not in raw:
        raw = "https://" + raw
    p = urlparse(raw)
    if not p.netloc:
        return None
    scheme = p.scheme if p.scheme in ("http", "https") else "https"
    return "%s://%s" % (scheme, p.netloc)


def _parse_version(text: str) -> Optional[tuple]:
    if not text:
        return None
    m = re.search(r"<version>\s*([\d.]+)\s*</version>", text, re.I)
    if not m:
        m = re.search(r"\b(1[01]\.\d+\.\d+)\b", text)
    if not m:
        return None
    parts = m.group(1).split(".")
    try:
        t = tuple(int(x) for x in parts[:3])
        return t + (0,) * (3 - len(t))
    except ValueError:
        return None


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        for k, v in attrs:
            if k.lower() == "href" and v:
                self.links.append(v)


def _extract_dangerous_links(html: str, base_url: str):
    p = _LinkParser()
    try:
        p.feed(html or "")
    except Exception:
        return []
    out = []
    for href in p.links:
        if any(href.lower().endswith(ext) for ext in DANGEROUS_EXT):
            out.append(urljoin(base_url, href))
    return list(dict.fromkeys(out))


def _detect(s, base: str, timeout: int) -> dict:
    hits = []
    version = None
    version_str = None
    for path in VERSION_PATHS:
        url = urljoin(base + "/", path.lstrip("/"))
        try:
            r = _get(s, url, timeout)
        except requests.RequestException:
            continue
        if r.status_code == 200:
            low = (r.text or "").lower()
            if "acym" in low or path.endswith(".css"):
                hits.append(url)
                vt = _parse_version(r.text if path.endswith(".xml") else "")
                if vt:
                    version = vt[:3]
                    version_str = ".".join(str(x) for x in version)

    page_hit = False
    try:
        r0 = _get(s, base + "/", timeout)
        page_hit = any(m in (r0.text or "").lower() for m in MARKERS)
    except requests.RequestException:
        pass
    try:
        r1 = _get(s, base + "/index.php?option=com_acym", timeout)
        if "acym" in (r1.text or "").lower():
            page_hit = True
    except requests.RequestException:
        pass

    patched = None
    if version:
        patched = not (version < FIX_VERSION)

    return {
        "component": bool(hits or page_hit),
        "manifest_hits": hits,
        "version": version,
        "version_str": version_str,
        "patched": patched,
    }


def _probe_upload_dir(s, base: str, timeout: int, scan: bool) -> dict:
    url = urljoin(base + "/", UPLOAD_WEB_PATH.lstrip("/"))
    row = {"upload_url": url, "reachable": False, "status_code": None, "suspicious_files": []}
    try:
        r = _get(s, url, timeout)
    except requests.RequestException as e:
        row["error"] = str(e)
        return row
    row["status_code"] = r.status_code
    row["reachable"] = r.status_code in (200, 403)
    if scan and r.status_code == 200:
        row["suspicious_files"] = _extract_dangerous_links(r.text, url)
    return row


def _verify_url(s, url: str, timeout: int, marker: str) -> dict:
    try:
        r = _get(s, url, timeout)
    except requests.RequestException as e:
        return {"url": url, "verified": False, "error": str(e)}
    body = r.text or ""
    return {
        "url": url,
        "status_code": r.status_code,
        "verified": r.status_code == 200 and marker in body,
        "body_snip": body[:200],
    }


# ─── public entrypoint ───

def exploit(target: str, debug: bool = False, cleanup: bool = True,
            timeout: int = DEFAULT_TIMEOUT, proxy: Optional[str] = None,
            scan_uploads: bool = False, verify_url: Optional[str] = None,
            shell_name: str = "pocbit_94132.php",
            verify_marker: str = "POCBIT-94132-OK",
            **kwargs) -> dict:
    """
    Run CVE-2026-94132 detection / verification against a single target.

    Args:
        target:        Joomla base URL or host (e.g. "victim.com")
        debug:         verbose logging (unused here; kept for contract symmetry)
        cleanup:       no-op (this function does not upload anything)
        timeout:       per-request timeout in seconds
        proxy:         optional http(s) proxy
        scan_uploads:  parse upload-dir listing for dangerous files
        verify_url:    if user already delivered a shell, verify it here
        shell_name:    expected PHP filename (for attack-note / hint)
        verify_marker: string that must appear in verified shell body
        **kwargs:      ignored

    Returns:
        dict with keys: success, target, vuln, output, details, error
    """
    if not _HAS_REQUESTS:
        return {
            "success": False,
            "target": target,
            "vuln": VULN_ID,
            "output": "",
            "details": {},
            "error": "requests library not installed (pip install requests)",
        }

    base = _normalize_base(target)
    if not base:
        return {
            "success": False,
            "target": target,
            "vuln": VULN_ID,
            "output": "",
            "details": {},
            "error": "invalid target url",
        }

    details = {"target": base}
    error = None
    success = False

    try:
        s = _mk_session(timeout, proxy)
    except Exception as e:
        return {
            "success": False,
            "target": base,
            "vuln": VULN_ID,
            "output": "",
            "details": details,
            "error": "session init failed: %s" % e,
        }

    try:
        det = _detect(s, base, timeout)
        details.update(det)

        if not det.get("component"):
            error = "com_acym not detected"
        elif det.get("patched") is True:
            error = "com_acym v%s is patched (>= 11.1.0)" % (det.get("version_str") or "?")
        else:
            upload = _probe_upload_dir(s, base, timeout, scan_uploads)
            details["upload_dir"] = upload

            vulnerable_upload_path = upload.get("reachable")
            suspicious = upload.get("suspicious_files") or []

            details["attack_note"] = (
                "Send email with PHP attachment (e.g. %s) to the POP3 mailbox "
                "configured in AcyMailing -> Mailbox actions; file lands under %s"
                % (shell_name, UPLOAD_WEB_PATH)
            )

            verified_shells = []
            if verify_url:
                v = _verify_url(s, verify_url, timeout, verify_marker)
                details["verify"] = v
                if v.get("verified"):
                    verified_shells.append(v["url"])

            if scan_uploads:
                for guess in suspicious:
                    v = _verify_url(s, guess, timeout, verify_marker)
                    if v.get("verified"):
                        verified_shells.append(v["url"])

            if verified_shells:
                details["shell_urls"] = verified_shells
                details["status"] = "shell_verified"
                success = True
            elif vulnerable_upload_path and suspicious:
                details["status"] = "suspicious_uploads_present"
                success = True
            elif vulnerable_upload_path:
                details["status"] = "vulnerable_upload_path_exposed"
                success = True
            else:
                details["status"] = "vulnerable_version_mailbox_vector"
                success = det.get("patched") is False
    except Exception as e:
        error = "unexpected: %s" % e
    finally:
        try:
            s.close()
        except Exception:
            pass

    if success and not error:
        status = details.get("status", "candidate")
        if status == "shell_verified":
            summary = "shell verified: %s" % ", ".join(details.get("shell_urls", []))
        elif status == "suspicious_uploads_present":
            summary = "vulnerable + existing dangerous files in %s" % UPLOAD_WEB_PATH
        elif status == "vulnerable_upload_path_exposed":
            summary = "vulnerable + upload path %s exposed" % UPLOAD_WEB_PATH
        else:
            summary = "vulnerable (mailbox vector, no HTTP confirmation)"
    else:
        summary = error or "not vulnerable / not detected"

    return {
        "success": success,
        "target": base,
        "vuln": VULN_ID,
        "output": summary,
        "details": details,
        "error": error if not success else None,
    }