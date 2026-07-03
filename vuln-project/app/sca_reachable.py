"""
Reachability-triggering usage of vulnerable functions from packages pinned in
requirements.txt. Semgrep Supply Chain flags a CVE as "reachable" when the
vulnerable function is actually called from your code (vs. just listed in a
manifest). Each function below is deliberately exercised for that reason.

DO NOT DEPLOY.
"""

import yaml                      # PyYAML==3.13  -> CVE-2020-1747 / CVE-2017-18342
from PIL import Image            # Pillow==5.2.0 -> CVE-2019-16865 / CVE-2020-11538
from jinja2 import Template      # Jinja2==2.10  -> CVE-2019-10906 (sandbox escape)
import paramiko                  # paramiko==2.0.0 -> CVE-2018-1000805 / CVE-2022-24302
from lxml import etree           # lxml==4.2.0   -> CVE-2020-27783 (XXE)
from cryptography.fernet import Fernet  # cryptography==2.3 -> CVE-2020-25659


def load_untrusted_yaml(raw_yaml: str):
    # Reachable use of yaml.load with the unsafe (default) Loader on
    # attacker-controlled input -> arbitrary object deserialization.
    return yaml.load(raw_yaml, Loader=yaml.Loader)


def open_untrusted_image(path: str):
    # Reachable use of Pillow's image decoder on an untrusted file path,
    # exercising the vulnerable image-parsing code path.
    img = Image.open(path)
    img.load()
    return img.size


def render_untrusted_template(user_template: str, context: dict):
    # Reachable Jinja2 Template() constructed directly from user input
    # (as opposed to a static template file) -> SSTI / sandbox escape.
    template = Template(user_template)
    return template.render(**context)


def ssh_connect_no_host_key_check(host: str, user: str, password: str):
    # Reachable paramiko client configured to auto-accept unknown host keys,
    # exercising the affected auth path with no verification.
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(host, username=user, password=password)
    return client


def parse_untrusted_xml(xml_bytes: bytes):
    # Reachable lxml parse with entity resolution enabled on untrusted
    # bytes -> XXE.
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    tree = etree.fromstring(xml_bytes, parser=parser)
    return tree


def encrypt_with_weak_key(data: bytes, key: bytes):
    # Reachable Fernet usage with a key derived elsewhere in the app rather
    # than a securely generated one -> exercises the vulnerable crypto path.
    f = Fernet(key)
    return f.encrypt(data)
