"""
Intentionally vulnerable Flask app for SAST testing (semgrep --config auto).
DO NOT DEPLOY.
"""

import os
import subprocess
import sqlite3
import pickle
import hashlib
import requests
from flask import Flask, request, render_template_string, redirect

from sca_reachable import (
    load_untrusted_yaml,
    open_untrusted_image,
    render_untrusted_template,
    parse_untrusted_xml,
)

app = Flask(__name__)

# Hardcoded, weak secret key (SAST + secrets)
app.config["SECRET_KEY"] = "dev-super-secret-key-12345"


@app.route("/user")
def get_user():
    # SQL Injection: string-formatted query built from user input
    user_id = request.args.get("id")
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = '" + user_id + "'"
    cursor.execute(query)
    return str(cursor.fetchall())


@app.route("/ping")
def ping():
    # Command Injection: user input passed straight to shell
    host = request.args.get("host")
    result = subprocess.check_output("ping -c 1 " + host, shell=True)
    return result


@app.route("/render")
def render():
    # Server-Side Template Injection (SSTI): user input rendered as a template
    name = request.args.get("name", "")
    template = "<h1>Hello " + name + "</h1>"
    return render_template_string(template)


@app.route("/download")
def download():
    # Path traversal: unsanitized filename used to read from disk
    filename = request.args.get("file")
    with open("/var/app/files/" + filename, "rb") as f:
        return f.read()


@app.route("/load-config")
def load_config():
    # Insecure deserialization via yaml.load (not safe_load) — calls the
    # shared helper in sca_reachable.py so Semgrep SCA can trace a reachable
    # call path to the vulnerable PyYAML function.
    raw = request.args.get("data")
    config = load_untrusted_yaml(raw)
    return str(config)


@app.route("/parse-xml")
def parse_xml():
    # Reachable call into lxml's vulnerable XML parsing path (XXE).
    xml_data = request.data
    tree = parse_untrusted_xml(xml_data)
    return str(tree)


@app.route("/thumbnail")
def thumbnail():
    # Reachable call into Pillow's image decoder on a user-supplied path.
    path = request.args.get("path")
    size = open_untrusted_image(path)
    return str(size)


@app.route("/preview")
def preview():
    # Reachable call into Jinja2 Template() built directly from user input.
    tpl = request.args.get("template", "")
    return render_untrusted_template(tpl, {"request": request})


@app.route("/session")
def load_session():
    # Insecure deserialization via pickle on untrusted input
    blob = request.args.get("blob").encode()
    data = pickle.loads(blob)
    return str(data)


@app.route("/hash")
def hash_password():
    # Weak cryptography: MD5 used for password hashing
    password = request.args.get("password", "")
    hashed = hashlib.md5(password.encode()).hexdigest()
    return hashed


@app.route("/fetch")
def fetch_url():
    # SSRF: server fetches an arbitrary user-supplied URL
    url = request.args.get("url")
    resp = requests.get(url, verify=False)  # also: disabled TLS verification
    return resp.text


@app.route("/redirect")
def open_redirect():
    # Open redirect: unsanitized redirect target
    target = request.args.get("next")
    return redirect(target)


if __name__ == "__main__":
    # Debug mode enabled + binds to all interfaces
    app.run(host="0.0.0.0", debug=True)
