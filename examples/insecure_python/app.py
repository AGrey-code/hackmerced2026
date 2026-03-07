import pickle
import sqlite3
import subprocess


def handle(user_input: str) -> None:
    # Injection: eval
    eval(user_input)

    # Injection: shell=True
    subprocess.run("echo " + user_input, shell=True)

    # Injection: SQL built as string
    con = sqlite3.connect(":memory:")
    cur = con.cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{user_input}'")

    # Integrity failure: unsafe deserialization
    pickle.loads(user_input.encode("utf-8"))


if __name__ == "__main__":
    DEBUG = True
    API_KEY = "super-secret-demo-key-123456"
    handle("2+2")
