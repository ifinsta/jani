def transfer(conn, source, target, amount):
    conn.execute("UPDATE accounts SET balance=balance-? WHERE id=?",(amount,source))
    conn.commit()
    conn.execute("UPDATE accounts SET balance=balance+? WHERE id=?",(amount,target))
    conn.commit()
