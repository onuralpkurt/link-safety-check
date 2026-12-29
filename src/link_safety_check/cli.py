import argparse
from .core import assess_url

def main(argv=None):
    p=argparse.ArgumentParser(description="Explain URL warning signs without opening or contacting the URL.")
    p.add_argument("url",help="URL pasted as text; it will not be opened")
    p.add_argument("--max-query-chars",type=int,default=2048)
    a=p.parse_args(argv)
    if a.max_query_chars<0: p.error("--max-query-chars must be non-negative")
    r=assess_url(a.url,a.max_query_chars)
    print(f"Risk: {r.risk.upper()}\nNormalized input: {r.normalized or '(unavailable)'}\nHost display: {r.display_host or '(none)'}\nHost ASCII: {r.ascii_host or '(none)'}")
    for f in r.findings: print(f"[{f.level.upper()}] {f.code}: {f.message}")
    return 1 if r.risk=="high" else 0
if __name__=="__main__": raise SystemExit(main())
