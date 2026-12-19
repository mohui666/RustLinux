import json
import os
import selectors
import socket
import sqlite3
import subprocess
import threading


def send(sock):
    with sock:
        sock.sendall(json.dumps(list(range(1, 101))).encode())


left, right = socket.socketpair()
with left, selectors.DefaultSelector() as poll:
    poll.register(left, selectors.EVENT_READ)
    peer = threading.Thread(target=send, args=(right,))
    peer.start()
    assert poll.select(3)
    with left.makefile("r") as stream:
        items = json.load(stream)
    peer.join(3)
    assert not peer.is_alive()

db = sqlite3.connect("/tmp/python.db")
with db:
    db.execute("create table t(v integer primary key)")
    db.executemany("insert into t values (?)", [(n,) for n in items])
db.close()
db = sqlite3.connect("/tmp/python.db")
assert db.execute("select count(*), sum(v) from t").fetchone() == (100, 5050)
assert db.execute("pragma integrity_check").fetchone() == ("ok",)
db.close()
os.unlink("/tmp/python.db")
cmd = subprocess.run(["/bin/echo", "guest"], check=True, stdout=subprocess.PIPE)
assert cmd.stdout == b"guest\n"
print("python thread socket json sqlite subprocess ok")
