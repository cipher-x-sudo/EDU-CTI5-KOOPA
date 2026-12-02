# Third-party code

Open-source components bundled into or adapted by KOOPA, with their licenses.

| Component | License | Used for |
|---|---|---|
| [dnspython](https://www.dnspython.org/) | ISC | Exposure: async DNS resolution of lookalike domains (extra `exposure`) |
| [httpx](https://www.python-httpx.org/) | BSD-3-Clause | Exposure: fetching suspected phishing pages (extra `exposure`) |
| [websockets](https://github.com/python-websockets/websockets) | BSD-3-Clause | Exposure: certstream (Certificate Transparency) client (extra `exposure`) |
| [dnstwist](https://github.com/elceef/dnstwist) (ideas only, no code copied) | Apache-2.0 | Exposure: choice of domain permutation types |
| MurmurHash3 by Austin Appleby (reimplemented in `backend/koopa/modules/exposure/hashing.py`) | Public domain | Exposure: Shodan-compatible favicon hash |
| [Telethon](https://github.com/LonamiWebs/Telethon) | MIT | Fraud: reading public Telegram channels and groups for scam campaigns (extra `fraud`, optional, imported lazily) |
