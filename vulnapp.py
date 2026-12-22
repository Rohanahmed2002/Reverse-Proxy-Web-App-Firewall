"""
VULNERABLE LAB APP - deliberately insecure, for testing the WAF only.

Contains three intentional flaws:
  /search?q=    SQL injection  (string-concatenated query, shows SQL errors)
  /item?id=     SQL injection  (numeric, good target for sqlmap)
  /login        SQL injection  (authentication bypass)
  /greet?name=  reflected XSS  (no output escaping)
  /view?file=   path traversal (no path sanitisation)

It binds to 127.0.0.1 only. NEVER expose it to a network or the internet.

Run:  python vulnapp.py        (listens on http://127.0.0.1:8081)
"""
import os
import sqlite3

from flask import Flask, Response, request

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "vuln.db")
FILES = os.path.join(BASE, "files")
app = Flask(__name__)


def init():
    os.makedirs(FILES, exist_ok=True)
    with open(os.path.join(FILES, "notes.txt"), "w") as f:
        f.write("Welcome to the lab app.\nThis is a harmless sample file.\n")
    with open(os.path.join(FILES, "about.txt"), "w") as f:
        f.write("Deliberately vulnerable app used to test the AI-WAF.\n")
    if os.path.exists(DB):
        os.remove(DB)
    con = sqlite3.connect(DB)
    con.executescript("""
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT);
        INSERT INTO products(name, price) VALUES
          ('Laptop', 899.0), ('Phone', 499.0), ('Headphones', 59.0), ('Keyboard', 39.0), ('Monitor', 199.0);
        INSERT INTO users(username, password) VALUES
          ('admin', 's3cretAdmin!'), ('alice', 'alicepw'), ('bob', 'bobpw');
    """)
    con.commit()
    con.close()


def query(sql):
    con = sqlite3.connect(DB)
    try:
        return con.execute(sql).fetchall(), None
    except Exception as e:  # errors are shown on purpose (helps error-based SQLi)
        return [], f"SQL error: {e}\nQuery: {sql}"
    finally:
        con.close()


def page(title, body):
    nav = ('<p><a href="/">Home</a> | <a href="/search">Search</a> | <a href="/login">Login</a> | '
           '<a href="/greet">Greet</a> | <a href="/view">Files</a></p>')
    return Response(f"<!doctype html><html><head><meta charset='utf-8'><title>{title}</title></head>"
                    f"<body style='font-family:sans-serif;max-width:720px;margin:30px auto'>"
                    f"<h2>Lab Shop <small style='color:#c33'>(vulnerable on purpose)</small></h2>{nav}<hr>{body}</body></html>")


@app.route("/")
def index():
    return page("Home", "<p>Welcome. Try the search, login, greet and file viewer pages.</p>"
                        "<p>Product pages: <a href='/item?id=1'>/item?id=1</a></p>")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows, err = query(f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'")
    out = f"<form><input name='q' value=''><button>Search</button></form><p>Results for: {q}</p>"
    out += f"<pre>{err}</pre>" if err else "<ul>" + "".join(f"<li>{r[1]} - ${r[2]}</li>" for r in rows) + "</ul>"
    return page("Search", out)


@app.route("/item")
def item():
    i = request.args.get("id", "1")
    rows, err = query(f"SELECT id, name, price FROM products WHERE id={i}")
    body = f"<pre>{err}</pre>" if err else (
        "".join(f"<h3>{r[1]}</h3><p>Price: ${r[2]}</p>" for r in rows) or "<p>No such item.</p>")
    return page("Item", body)


@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u, p = request.form.get("username", ""), request.form.get("password", "")
        rows, err = query(f"SELECT id, username FROM users WHERE username='{u}' AND password='{p}'")
        msg = f"<pre>{err}</pre>" if err else (
            f"<p style='color:green'>Welcome back, {rows[0][1]}!</p>" if rows else "<p style='color:red'>Invalid credentials.</p>")
    form = ("<form method='post'>User: <input name='username'><br>Pass: <input name='password' type='password'><br>"
            "<button>Login</button></form>")
    return page("Login", form + msg)


@app.route("/greet")
def greet():
    name = request.args.get("name", "")
    return page("Greet", f"<form><input name='name'><button>Greet</button></form><h3>Hello, {name}!</h3>")


@app.route("/view")
def view():
    f = request.args.get("file", "notes.txt")
    try:
        with open(os.path.join(FILES, f), "r", errors="ignore") as fh:
            content = fh.read()
    except Exception as e:
        content = f"Error: {e}"
    return page("Files", f"<p>Try: <a href='/view?file=notes.txt'>notes.txt</a>, "
                         f"<a href='/view?file=about.txt'>about.txt</a></p><pre>{content}</pre>")


if __name__ == "__main__":
    init()
    print("Vulnerable lab app on http://127.0.0.1:8081  (localhost only - do not expose!)")
    app.run(host="127.0.0.1", port=8081)
