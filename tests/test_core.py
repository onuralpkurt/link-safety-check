import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parents[1]/"src"))
from link_safety_check.core import assess_url
class URLTests(unittest.TestCase):
 def codes(self,u): return {f.code for f in assess_url(u).findings}
 def test_ordinary(self):
  r=assess_url("https://example.org/path"); self.assertEqual(r.risk,"low"); self.assertEqual(r.ascii_host,"example.org")
 def test_userinfo_lookalike(self): self.assertTrue({"userinfo","lookalike-host"}<=self.codes("https://user@paypal-example.invalid"))
 def test_unicode_punycode(self):
  r=assess_url("https://раypal.example/"); self.assertIn("unicode-host",{f.code for f in r.findings}); self.assertTrue(r.ascii_host.startswith("xn--"))
 def test_ip_port_query_scheme(self):
  r=assess_url("http://192.0.2.5:22/?"+"x"*10,5); self.assertTrue({"ip-literal","risky-port","excessive-query"}<={f.code for f in r.findings}); self.assertIn("non-web-scheme",self.codes("javascript:alert(1)"))
 def test_bad_port_empty(self): self.assertIn("invalid-port",self.codes("https://example.org:99999")); self.assertIn("empty",self.codes(" "))
if __name__=="__main__": unittest.main()
