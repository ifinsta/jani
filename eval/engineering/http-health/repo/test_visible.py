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
class T(unittest.TestCase):
    def test_unready(self):self.assertEqual(fetch({"ready":False}),(503,{"ready":False}))
    def test_ready(self):self.assertEqual(fetch({"ready":True}),(200,{"ready":True}))
