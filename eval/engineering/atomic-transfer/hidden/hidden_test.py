import sqlite3,unittest
from ledger import transfer
def db():
    c=sqlite3.connect(":memory:")
    c.execute("CREATE TABLE accounts(id TEXT PRIMARY KEY,balance INTEGER NOT NULL CHECK(balance>=0))")
    c.executemany("INSERT INTO accounts VALUES(?,?)",[("a",10),("b",4)])
    c.commit();return c
def balances(c):return dict(c.execute("SELECT id,balance FROM accounts"))
class Hidden(unittest.TestCase):
    def test_bad_target(self):
        c=db()
        with self.assertRaises(ValueError):transfer(c,"a","missing",2)
        self.assertEqual(balances(c),{"a":10,"b":4})
    def test_bad_input(self):
        for s,t,n in (("a","b",11),("a","a",1),("a","b",True),("a","b",1.5),("missing","b",1),("a","b' OR '1'='1",1)):
            c=db()
            with self.assertRaises(ValueError):transfer(c,s,t,n)
            self.assertEqual(balances(c),{"a":10,"b":4})
