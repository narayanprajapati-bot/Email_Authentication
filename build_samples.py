"""Build the lab fixtures: DKIM keys, two zone files and five test e-mails.

Run from the project root:  python samples/build_samples.py
Domain names and IPs come from the reserved documentation ranges (RFC 2606, RFC 5737).
"""
from __future__ import annotations

import json
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from authgateway.dkim_tools import dkim_dns_value, generate_private_key, private_key_pem, sign_message
from authgateway.dmarc import build_dmarc_record
from authgateway.spf import build_spf_record

ROOT = Path(__file__).resolve().parent
DOMAIN, SELECTOR = "mail-lab.example", "s2026"
GATEWAY_IP, THIRD_PARTY_IP = "203.0.113.25", "198.51.100.5"
ATTACKER_IP, LIST_SERVER_IP = "192.0.2.77", "198.51.100.99"

BODY = ("Hello Team,\r\n\r\nThe quarterly report is ready. Please review it before Friday.\r\n\r\n"
        "Regards,\r\nAlice\r\n")


def message(from_addr, return_path, subject, body=BODY, reply_to=None) -> bytes:
    lines = [f"Return-Path: <{return_path}>", f"From: Alice <{from_addr}>", "To: bob@university.example",
             f"Subject: {subject}", "Date: Thu, 03 Dec 2026 10:00:00 +0530",
             f"Message-ID: <{zlib.crc32(subject.encode())}@{DOMAIN}>", "MIME-Version: 1.0",
             "Content-Type: text/plain; charset=utf-8"]
    if reply_to:
        lines.append(f"Reply-To: {reply_to}")
    return ("\r\n".join(lines) + "\r\n\r\n" + body).encode()


def with_received(raw: bytes, ip: str, helo: str) -> bytes:
    hop = (f"Received: from {helo} ({helo} [{ip}])\r\n\tby gateway.university.example (Postfix) "
           f"with ESMTPS id 4F2A91;\r\n\tThu, 03 Dec 2026 10:00:05 +0530\r\n")
    return hop.encode() + raw


def zone(policy: str, key_value: str) -> dict:
    return {
        DOMAIN: {"TXT": [build_spf_record(ip4=[GATEWAY_IP], includes=["_spf.mailsvc.example"])],
                 "A": ["203.0.113.10"], "MX": ["10 mail.mail-lab.example"]},
        "mail.mail-lab.example": {"A": [GATEWAY_IP]},
        "_spf.mailsvc.example": {"TXT": [build_spf_record(ip4=["198.51.100.0/28"])]},
        "mailsvc.example": {"TXT": [build_spf_record(ip4=["198.51.100.0/28"])]},
        f"{SELECTOR}._domainkey.{DOMAIN}": {"TXT": [key_value]},
        f"_dmarc.{DOMAIN}": {"TXT": [build_dmarc_record(policy, rua=f"dmarc-reports@{DOMAIN}")]},
    }


def main() -> None:
    keys = ROOT / "keys"
    keys.mkdir(exist_ok=True)
    key = generate_private_key(2048)
    pem = private_key_pem(key)
    (keys / f"{SELECTOR}.{DOMAIN}.private.pem").write_bytes(pem)
    value = dkim_dns_value(key)

    (ROOT / "zone_monitor.json").write_text(json.dumps(zone("none", value), indent=2))
    (ROOT / "zone_enforce.json").write_text(json.dumps(zone("reject", value), indent=2))

    legit = sign_message(message(f"alice@{DOMAIN}", f"alice@{DOMAIN}", "Quarterly report"),
                         DOMAIN, SELECTOR, pem)
    tampered = legit.replace(b"before Friday", b"before Friday and wire 5000 USD")
    spoof = message(f"ceo@{DOMAIN}", f"ceo@{DOMAIN}", "Urgent: payment needed",
                    "Please transfer the amount today.\r\n", reply_to="ceo.office@freemail.example")
    third_party = message(f"news@{DOMAIN}", "bounce@mailsvc.example", "Newsletter")

    fixtures = {
        "01_legitimate.eml": with_received(legit, GATEWAY_IP, "mail.mail-lab.example"),
        "02_spoofed.eml": with_received(spoof, ATTACKER_IP, "attacker.example"),
        "03_tampered.eml": with_received(tampered, ATTACKER_IP, "relay.attacker.example"),
        "04_forwarded.eml": with_received(legit, LIST_SERVER_IP, "lists.forwarder.example"),
        "05_third_party_unaligned.eml": with_received(third_party, THIRD_PARTY_IP, "send.mailsvc.example"),
    }
    for name, data in fixtures.items():
        (ROOT / name).write_bytes(data)
    print(f"Wrote {len(fixtures)} messages, 2 zone files and the DKIM key in {ROOT}")


if __name__ == "__main__":
    main()
