import csv
import gzip
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from loglens import parse, labels, lines, mask_ip, safe_csv, MAX_LINE

HERE=Path(__file__).resolve().parent
CONFIG=json.loads((HERE/"demo/config.json").read_text(encoding="utf-8"))
FIELDS=CONFIG["json_fields"]
RULE=CONFIG["rules"]

def call(config, out, *, raw=False):
    return subprocess.run([sys.executable,str(HERE/"loglens.py"),"--config",str(config),"--date","2026-12-26","--out",str(out)]+(["--include-sensitive"] if raw else []),capture_output=True,text=True)

def csv_rows(path):
    with path.open(encoding="utf-8-sig",newline="") as f:
        return list(csv.DictReader(f))

class Tests(unittest.TestCase):
    def test_classes(self):
        self.assertEqual(labels(503,"upstream timed out",RULE),["http_5xx","timeout"])
        self.assertEqual(labels(504,"",RULE),["http_5xx","timeout"])
        self.assertEqual(labels(200,"connection refused",RULE),["connection_refused"])
        self.assertEqual(labels(200,"ok",RULE),[])
    def test_parse(self):
        ng='192.0.2.11 - - [26/Dec/2026:08:00:01 +0800] "GET /api?secret=x HTTP/1.1" 500 13 "-" "test"'
        t,ip,path,status,msg=parse(ng,FIELDS)
        self.assertEqual((t.isoformat(),ip,path,status,msg),("2026-12-26T08:00:01+08:00","192.0.2.11","/api",500,""))
        # Timestamp timezone is required for safe day grouping.
        with self.assertRaises(ValueError):
            parse('{"timestamp":"2026-12-26T08:00:01","status":500}',FIELDS)
    def test_privacy(self):
        self.assertEqual(mask_ip("192.0.2.11"),"192.0.2.0/24")
        self.assertEqual(mask_ip("2001:db8::42"),"2001:db8::/48")
        self.assertEqual(mask_ip("unknown-user"),"[redacted]")
        self.assertTrue(safe_csv(" =HYPERLINK(...)").startswith("'"))
    def test_line_bounds(self):
        import io
        data = b"a"*(MAX_LINE*3+5)+b"\nvalid\n\xff\n"
        self.assertEqual(list(lines(io.BytesIO(data))),[None,"valid",None])
    def test_end_to_end(self):
        originals=list((HERE/"demo/logs").glob("*"))
        before=[hashlib.sha256(f.read_bytes()).digest() for f in originals]
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            o=d/"new"
            run=call(HERE/"demo/config.json",o)
            self.assertEqual(run.returncode,0,run.stderr)
            report=json.loads(run.stdout)
            self.assertEqual(report["counts"]["files"],3)
            self.assertEqual(report["counts"]["read_records"],11)
            self.assertEqual(report["counts"]["records_for_day"],8)
            self.assertEqual(report["counts"]["malformed"],2)
            self.assertEqual(report["counts"]["other_day"],1)
            self.assertEqual(report["counts"]["unique_anomalous_records"],6)
            self.assertEqual(report["categories"],{"http_5xx":4,"timeout":3,"connection_refused":1})
            summary={(x["error_type"],x["request_path"]):int(x["count"]) for x in csv_rows(o/"daily_summary.csv")}
            self.assertEqual(summary,{("http_5xx","/api/pay"):2,("http_5xx","/api/cart"):1,("http_5xx","/status"):1,("timeout","/api/cart"):2,("timeout","/status"):1,("connection_refused","/api/cart"):1})
            anomalies=csv_rows(o/"anomalies.csv")
            self.assertEqual(len(anomalies),8)
            self.assertTrue(all(row["raw_log_line"].startswith("[omitted") for row in anomalies))
            self.assertNotIn("demo-token",(o/"anomalies.csv").read_text())
            self.assertNotEqual(call(HERE/"demo/config.json",o).returncode,0)
            raw=d/"explicit-private"
            rr=call(HERE/"demo/config.json",raw,raw=True)
            self.assertEqual(rr.returncode,0)
            self.assertIn("demo-token",(raw/"anomalies.csv").read_text())
        self.assertEqual(before,[hashlib.sha256(f.read_bytes()).digest() for f in originals])
    def test_read_error(self):
        cfg=CONFIG.copy()
        with tempfile.TemporaryDirectory() as d:
            d=Path(d)
            inputs=d/"logs"
            inputs.mkdir()
            (inputs/"bad.log.gz").write_bytes(b'not-gzip')
            cfg["input_dir"]=str(inputs)
            cp=d/"config.json"
            cp.write_text(json.dumps(cfg))
            o=d/"report"
            run=call(cp,o)
            self.assertEqual(run.returncode,2)
            self.assertTrue(json.loads(run.stdout)["warnings"])
            self.assertIn("需复核",(o/"report.md").read_text())
if __name__=="__main__":
    unittest.main(verbosity=2)

