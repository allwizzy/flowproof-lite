import copy
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from contextlib import redirect_stdout, redirect_stderr

from flowproof.core import audit, sanitize, REDACTED, MAX_BYTES
from flowproof.__main__ import main, read_json

def valid():
    return {
        "active": True,
        "nodes": [{"id":"a", "name":"A", "type":"n8n-nodes-base.manualTrigger"},
                  {"id":"b", "name":"B", "type":"n8n-nodes-base.httpRequest"}],
        "connections":{"A":{"main":[[{"node":"B","type":"main","index":0}]]}}
    }
def codes(obj):
    return {f["code"] for f in audit(obj)["findings"]}
class AuditTests(unittest.TestCase):
    def test_valid(self):
        r = audit(valid())
        self.assertEqual(r["summary"], {"nodes":2,"edges":1,"errors":0,"warnings":0})
    def test_root_array(self):
        self.assertIn("ROOT_TYPE", codes([]))
    def test_missing_nodes(self):
        self.assertIn("NODES_TYPE", codes({"connections":{}}))
    def test_missing_connections(self):
        self.assertIn("CONNECTIONS_TYPE", codes({"nodes":[]}))
    def test_malformed_node(self):
        v=valid(); v["nodes"].append(None)
        self.assertIn("NODE_TYPE",codes(v))
    def test_duplicate_name(self):
        v=valid(); v["nodes"][1]["name"]="A"
        self.assertIn("DUPLICATE_NAME",codes(v))
    def test_duplicate_id(self):
        v=valid(); v["nodes"][1]["id"]="a"
        self.assertIn("DUPLICATE_ID",codes(v))
    def test_blank_name(self):
        v=valid(); v["nodes"][0]["name"]=" "
        self.assertIn("NODE_NAME",codes(v))
    def test_missing_type(self):
        v=valid();del v["nodes"][0]["type"]
        self.assertIn("NODE_KIND",codes(v))
    def test_unknown_source(self):
        v=valid();v["connections"]["Missing"]=v["connections"].pop("A")
        self.assertIn("UNKNOWN_SOURCE",codes(v))
    def test_unknown_target(self):
        v=valid();v["connections"]["A"]["main"][0][0]["node"]="Missing"
        self.assertIn("UNKNOWN_TARGET",codes(v))
    def test_boolean_index(self):
        v=valid();v["connections"]["A"]["main"][0][0]["index"]=True
        self.assertIn("EDGE_INDEX",codes(v))
    def test_negative_index(self):
        v=valid();v["connections"]["A"]["main"][0][0]["index"]=-1
        self.assertIn("EDGE_INDEX",codes(v))
    def test_invalid_connection_group(self):
        v=valid();v["connections"]["A"]["main"]=[{}]
        self.assertIn("CONNECTION_SHAPE",codes(v))
    def test_edge_kind(self):
        v=valid();del v["connections"]["A"]["main"][0][0]["type"]
        self.assertIn("EDGE_KIND",codes(v))
    def test_empty_outputs(self):
        v=valid();v["connections"]["A"]["main"].append([])
        self.assertEqual(audit(v)["summary"]["errors"],0)
    def test_review_execution(self):
        v=valid();v["nodes"][1]["type"]="n8n-nodes-base.code"
        self.assertIn("REVIEW_EXECUTION",codes(v))
    def test_credentials_field(self):
        v=valid();v["nodes"][0]["credentials"]={"test":{"id":"private-ref"}}
        self.assertIn("CREDENTIAL_FIELD",codes(v))
    def test_sensitive_header(self):
        v=valid();v["nodes"][0]["parameters"]={"headers":[{"name":"x-api-key","value":"secret123"}]}
        self.assertIn("CREDENTIAL_FIELD",codes(v))
        self.assertNotIn("secret123",json.dumps(audit(v)))
    def test_token_pattern(self):
        v=valid();v["nodes"][0]["parameters"]={"note":"ghp_123456789012345"}
        self.assertIn("SECRET_PATTERN",codes(v))
    def test_pinned_data(self):
        v=valid();v["pinData"]={"A":[{"json":{"private":"abc"}}]}
        self.assertIn("EMBEDDED_DATA",codes(v))
    def test_report_does_not_echo_bad_name(self):
        v=valid();v["connections"]["DO_NOT_PRINT"]=v["connections"].pop("A")
        self.assertNotIn("DO_NOT_PRINT",json.dumps(audit(v)))
class SanitizationTests(unittest.TestCase):
    def test_copy_preserves_input(self):
        v=valid();v["nodes"][0]["parameters"]={"password":"secret"}
        old=copy.deepcopy(v); clean,n=sanitize(v)
        self.assertEqual(v,old)
        self.assertEqual(clean["nodes"][0]["parameters"]["password"],REDACTED)
        self.assertFalse(clean["active"])
        self.assertGreaterEqual(n,2)
    def test_remove_pins_static_credentials(self):
        v=valid();v["pinData"]={"something":"secret"};v["staticData"]={"anything":"secret"}
        v["nodes"][0]["credentials"]={"something":"secret"}
        clean,_=sanitize(v)
        self.assertNotIn("pinData",clean)
        self.assertNotIn("staticData",clean)
        self.assertNotIn("credentials",clean["nodes"][0])
    def test_redact_header_and_url(self):
        v=valid();v["nodes"][0]["parameters"]={"headers":[{"name":"Authorization","value":"Bearer test"}],"url":"https://user:password@example.invalid"}
        c,_=sanitize(v);p=c["nodes"][0]["parameters"]
        self.assertEqual(p["headers"][0]["value"],REDACTED)
        self.assertEqual(p["url"],REDACTED)
    def test_redact_expression_in_secret_field(self):
        v=valid();v["nodes"][0]["parameters"]={"apiKey":"={{ $env.EXAMPLE_SECRET }}"}
        clean,_=sanitize(v)
        self.assertEqual(clean["nodes"][0]["parameters"]["apiKey"],REDACTED)
    def test_keep_graph(self):
        v=valid();c,_=sanitize(v)
        self.assertEqual(c["connections"],v["connections"])
        self.assertEqual(audit(c)["summary"]["errors"],0)
    def test_idempotent(self):
        v=valid();v["nodes"][0]["parameters"]={"password":"fake"}
        c,_=sanitize(v);d,n=sanitize(c)
        self.assertEqual(c,d);self.assertEqual(n,0)
    def test_invalid_root(self):
        with self.assertRaises(ValueError): sanitize([])
class CliTests(unittest.TestCase):
    def run_cli(self, args):
        with redirect_stdout(io.StringIO()) as out,redirect_stderr(io.StringIO()) as err:
            status=main(args)
        return status,out.getvalue(),err.getvalue()
    def test_cli_json(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"in.json";p.write_text(json.dumps(valid()))
            code,out,_=self.run_cli(["audit",str(p),"--format","json"])
            self.assertEqual(code,0);self.assertEqual(json.loads(out)["summary"]["edges"],1)
    def test_cli_strict(self):
        with TemporaryDirectory() as d:
            v=valid();v["pinData"]={"A":[]}
            p=Path(d)/"in.json";p.write_text(json.dumps(v))
            self.assertEqual(self.run_cli(["audit",str(p),"--strict"])[0],1)
    def test_refuse_overwrite(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"in.json";p.write_text(json.dumps(valid()));before=p.read_bytes()
            code,*_=self.run_cli(["sanitize",str(p),"-o",str(p)])
            self.assertEqual(code,2);self.assertEqual(p.read_bytes(),before)
    def test_write_new(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"in.json";p.write_text(json.dumps(valid()));q=Path(d)/"out.json"
            code,*_=self.run_cli(["sanitize",str(p),"-o",str(q)])
            self.assertEqual(code,0);self.assertFalse(json.loads(q.read_text())["active"])
    def test_invalid_json(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"in.json";p.write_text("bad")
            self.assertEqual(self.run_cli(["audit",str(p)])[0],2)
    def test_duplicate_json_keys(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"in.json";p.write_text('{"nodes":[],"nodes":[]}')
            with self.assertRaises(ValueError):read_json(p)
    def test_large_input(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"in.json";p.write_bytes(b" "*(MAX_BYTES+1))
            with self.assertRaises(ValueError):read_json(p)
    def test_no_output_with_invalid_graph(self):
        with TemporaryDirectory() as d:
            p=Path(d)/"in.json";p.write_text("{}");q=Path(d)/"out.json"
            self.assertEqual(self.run_cli(["sanitize",str(p),"-o",str(q)])[0],1)
            self.assertFalse(q.exists())
if __name__ == "__main__": unittest.main()
