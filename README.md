# Secure Email Authentication Gateway (SPF, DKIM, DMARC)

A Python toolkit that generates and publishes the DNS data for SPF, DKIM and DMARC,
signs outgoing mail, and analyses raw headers to show how an inbound gateway would judge a message.

```
authgateway/   dns_resolver, spf, dkim_tools, dmarc, header_parser, analyzer, cli, webapp
tests/         20 unit and end-to-end tests
samples/       build_samples.py, zone files and 5 test e-mails
deploy/        Postfix + OpenDKIM + OpenDMARC reference configuration
```

## Quick start
```bash
pip install -r requirements.txt
python samples/build_samples.py                 # keys, zones, test e-mails
python -m unittest discover -s tests -v         # run the test-suite

# CLI header analysis (offline, using the sample zone)
python -m authgateway analyze --in samples/02_spoofed.eml --zone samples/zone_enforce.json

# Web tool at http://127.0.0.1:5000
python -m authgateway web --zone samples/zone_monitor.json

# Real domain: generate key, print the DNS records, sign a message
python -m authgateway keygen --domain example.org --selector s2026 --out keys
python -m authgateway dns-records --domain example.org --ip4 <server-ip> --selector s2026 \
        --public-key keys/s2026.example.org.public.pem --dmarc-policy none --rua dmarc@example.org
python -m authgateway sign --in msg.eml --out signed.eml --domain example.org \
        --selector s2026 --key keys/s2026.example.org.private.pem
python -m authgateway analyze --in signed.eml            # live DNS
```
Exit codes of `analyze`: 0 = pass/info, 1 = warning (monitor/no policy), 2 = fail.
