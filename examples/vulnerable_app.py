from flask import Flask, request
import os
import sqlite3
import requests
import subprocess

app = Flask(__name__)


@app.route('/orders/<id>')
def get_order(id):
    conn = sqlite3.connect('db.sqlite3')
    # intentionally vulnerable demo pattern
    return conn.execute(f"SELECT * FROM orders WHERE id = {request.args.get('id')}").fetchall()


@app.route('/ping')
def ping():
    url = request.args.get('url')
    return requests.get(url).text


@app.route('/exec')
def cmd():
    cmd = request.args.get('cmd')
    return subprocess.run(f"echo {cmd}", shell=True, capture_output=True, text=True).stdout


@app.route('/hello')
def hello():
    return f"<h1>{request.args.get('name', '')}</h1>"


if __name__ == '__main__':
    app.run(port=5001)
