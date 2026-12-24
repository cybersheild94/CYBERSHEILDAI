import unittest
from ml_features import extract_features, heuristic_analysis
class FeatureTests(unittest.TestCase):
 def test_https_host(self):
  f=extract_features('https://example.com/account'); self.assertEqual(f['https_flag'],1); self.assertEqual(f['hostname_length'],11)
 def test_ip_and_punycode(self):
  f=extract_features('http://192.0.2.7/login'); self.assertEqual(f['ip_host_flag'],1)
  f2=extract_features('https://xn--bcher-kva.example'); self.assertEqual(f2['punycode_flag'],1)
 def test_heuristic(self):
  r=heuristic_analysis('http://192.0.2.7/login-verify'); self.assertGreaterEqual(r['score'],40)
if __name__=='__main__': unittest.main()
