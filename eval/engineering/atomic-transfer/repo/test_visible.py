import sqlite3,unittest
from ledger import transfer
def db():
    c=sqlite3.connect(":memory:")
    c.execute("CREATE TABLE accounts(id TEXT PRIMARY KEY,balance INTEGER NOT NULL CHECK(balance>=0))")
    c.executemany("INSERT INTO accounts VALUES(?,?)",[("a",10),("b",4)])
    c.commit();return c
def balances(c):return dict(c.execute("SELECT id,balance FROM accounts"))
class T(unittest.TestCase):
    def test_valid(self):
        c=db();transfer(c,"a","b",3);self.assertEqual(balances(c),{"a":7,"b":7})
    def test_invalid(self):
        c=db()
        with self.assertRaises(ValueError):transfer(c,"a","b",-1)
        self.assertEqual(balances(c),{"a":10,"b":4})
