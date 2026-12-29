"""Parse and flag URL features without resolving hosts or making network requests."""
from __future__ import annotations
import ipaddress
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

SUSPICIOUS_SCHEMES = {"javascript", "data", "file", "vbscript"}
RISKY_PORTS = {21,22,23,25,110,135,139,445,1433,3306,3389,5900,6379}
CONFUSABLES = str.maketrans({"а":"a","е":"e","о":"o","р":"p","с":"c","х":"x","у":"y","і":"i","ј":"j","к":"k","м":"m","т":"t","в":"b","н":"h","ѕ":"s","ο":"o","ρ":"p","ν":"v","τ":"t","χ":"x","α":"a","ε":"e"})
BRANDS = ("google","apple","microsoft","paypal","amazon","facebook","instagram","netflix","github","bank")

@dataclass(frozen=True)
class Finding:
    level: str
    code: str
    message: str
@dataclass(frozen=True)
class Assessment:
    input: str
    normalized: str
    display_host: str
    ascii_host: str
    findings: tuple[Finding, ...]
    @property
    def risk(self):
        levels={f.level for f in self.findings}
        return "high" if "high" in levels else "medium" if "medium" in levels else "low"

def assess_url(value: str, max_query_chars: int = 2048) -> Assessment:
    """Assess pasted URL text only: no DNS, network, browser, or file access."""
    if not isinstance(value,str): raise TypeError("URL must be text")
    raw=value.strip(); findings=[]
    if not raw: return Assessment(value,"","","",(Finding("high","empty","No URL was provided."),))
    if max_query_chars < 0: raise ValueError("max_query_chars must be non-negative")
    if any(unicodedata.category(c)=="Cc" for c in raw): findings.append(Finding("high","control-character","Contains control characters; remove them before use."))
    try: parts=urlsplit(raw)
    except ValueError: return Assessment(raw,"","","",(Finding("high","parse-error","URL could not be parsed safely."),))
    scheme=parts.scheme.lower()
    if not scheme: findings.append(Finding("medium","missing-scheme","No scheme is present; verify the intended destination."))
    elif scheme not in {"http","https"}: findings.append(Finding("high" if scheme in SUSPICIOUS_SCHEMES else "medium","non-web-scheme",f"Scheme '{scheme}' is not ordinary HTTP(S)."))
    if parts.username is not None or parts.password is not None: findings.append(Finding("high","userinfo","Contains user information before the host, potentially disguising the destination."))
    hostname=parts.hostname or ""; ascii_host=""; display_host=hostname
    if not hostname and scheme in {"http","https"}: findings.append(Finding("high","missing-host","HTTP(S) URL has no hostname."))
    if hostname:
        try:
            ip=ipaddress.ip_address(hostname.strip("[]")); ascii_host=str(ip)
            findings.append(Finding("medium","ip-literal","Uses a numeric IP address instead of a domain name; verify independently."))
        except ValueError:
            try:
                ascii_host=hostname.encode("idna").decode("ascii").lower()
                display_host=ascii_host.encode("ascii").decode("idna")
            except (UnicodeError,ValueError):
                ascii_host=hostname.lower(); findings.append(Finding("high","invalid-host","Hostname cannot be safely converted to ASCII."))
            if any(ord(c)>127 for c in hostname):
                findings.append(Finding("medium","unicode-host",f"Hostname includes Unicode. ASCII/punycode form: {ascii_host}"))
                skeleton=unicodedata.normalize("NFKD",hostname).translate(CONFUSABLES).casefold()
                for brand in BRANDS:
                    if brand in skeleton and brand not in ascii_host.casefold():
                        findings.append(Finding("high","lookalike-host",f"Unicode hostname resembles familiar name '{brand}'; inspect the ASCII hostname.")); break
            for label in ascii_host.rstrip(".").split("."):
                for brand in BRANDS:
                    if brand in label.casefold() and label.casefold()!=brand and not label.casefold().startswith("xn--"):
                        findings.append(Finding("medium","lookalike-host",f"Hostname label '{label}' includes familiar name '{brand}' with extra characters.")); break
                else: continue
                break
    try:
        port=parts.port
        if port in RISKY_PORTS: findings.append(Finding("medium","risky-port",f"Uses uncommon service port {port}; confirm it is expected."))
        elif port is not None and port not in {80,443}: findings.append(Finding("low","nonstandard-port",f"Uses non-default web port {port}."))
    except ValueError: findings.append(Finding("high","invalid-port","Port is malformed or out of range."))
    if len(parts.query)>max_query_chars: findings.append(Finding("medium","excessive-query",f"Query is unusually long ({len(parts.query)} characters; limit {max_query_chars})."))
    normalized=raw
    if parts.scheme and parts.netloc:
        normalized=f"{scheme}://{parts.netloc}{parts.path}"+(f"?{parts.query}" if parts.query else "")+(f"#{parts.fragment}" if parts.fragment else "")
    if not findings: findings.append(Finding("low","no-obvious-issue","No configured heuristic triggered. This is not proof the URL is safe."))
    return Assessment(raw,normalized,display_host,ascii_host,tuple(findings))
