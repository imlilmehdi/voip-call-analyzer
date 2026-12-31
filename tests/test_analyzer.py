import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parents[1]/"src"))
import voip_call_analyzer as v
class T(unittest.TestCase):
 def test_log(self):
  r=v.analyze_log("PJSIP/1001 Call-ID: a SIP/2.0 486 Busy\nPJSIP/1002 Call-ID: b SIP/2.0 503 Down")
  self.assertEqual(r["unique_call_ids"],2); self.assertEqual(r["failure_reasons"]["busy here"],1); self.assertNotIn("1001",str(r["endpoints"]))
 def test_cdr(self):
  r=v.analyze_cdr(Path(__file__).parents[1]/"examples/cdr.csv"); self.assertEqual(r["calls"],3); self.assertEqual(r["answered"],1)
if __name__=="__main__": unittest.main()
