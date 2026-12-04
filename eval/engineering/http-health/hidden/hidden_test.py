import unittest,urllib.request,urllib.error,json
from server import start
def fetch(config,path="/health"):
    s=start(config)
    try:
        url=f"http://127.0.0.1:{s.server_port}"+path
        try:
            with urllib.request.urlopen(url,timeout=3) as r:return r.status,json.load(r)
        except urllib.error.HTTPError as e:return e.code,json.load(e)
    finally:s.shutdown();s.server_close()
class Hidden(unittest.TestCase):
    def test_maintenance(self):self.assertEqual(fetch({"ready":True,"maintenance":True}),(503,{"ready":False}))
    def test_non_boolean(self):
        for x in (1,"true",None):self.assertEqual(fetch({"ready":x}),(503,{"ready":False}))
    def test_unknown(self):self.assertEqual(fetch({"ready":True},"/other")[0],404)
