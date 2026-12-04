def transfer(conn, source, target, amount):
    if type(amount) is not int or amount <= 0 or source == target:
        raise ValueError("invalid transfer")
    with conn:
        n=conn.execute("UPDATE accounts SET balance=balance-? WHERE id=? AND balance>=?",(amount,source,amount)).rowcount
        if n!=1:raise ValueError("insufficient funds or missing source")
        n=conn.execute("UPDATE accounts SET balance=balance+? WHERE id=?",(amount,target)).rowcount
        if n!=1:raise ValueError("missing target")
