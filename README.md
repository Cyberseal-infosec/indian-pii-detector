# Indian PII Detector for Burp Suite

A Burp Suite extension that finds **Indian personal and financial identifiers** in HTTP responses while you test, so data exposure, IDOR and excessive-data issues stand out straight away.

Built by **[TheCyberSeal](https://www.thecyberseal.com/)**.

## What it detects

| Identifier | How it is validated | Confidence |
|---|---|---|
| Aadhaar number | 12 digits, first digit 2-9, **Verhoeff checksum** (the UIDAI algorithm) | Firm |
| PAN | `AAAAA9999A` format with a valid holder-type letter | Firm |
| GSTIN | Format plus the **mod-36 check character** | Firm |
| UPI ID | `name@handle` with known UPI handles only (`@okaxis`, `@ybl`, `@paytm` ...), so normal emails are not flagged | Firm |
| Indian mobile number | 10 digits starting 6-9, optional `+91` / `91` / `0` | Tentative |
| IFSC code | `AAAA0XXXXXX` format | Tentative |

Checksums cut out most of the false positives that plain regex tools produce, such as order IDs and timestamps that look like Aadhaar numbers.

## Screenshots

![Proxy history highlighting](proxy-history.png)

![Indian PII tab](pii-tab.png)

## Features

- **Works in Burp Suite Community Edition.** Matching Proxy history entries are highlighted (red for strong matches, orange for weaker ones) with a note such as `PII: AADHAAR x2, PAN x1`.
- **"Indian PII" tab** with a de-duplicated table of findings (host, path, type, value, confidence), a **Mask values** toggle, and **CSV export** for your report.
- **Burp Suite Professional:** also raises a passive scanner issue, *"Indian PII disclosed in response"*, with the matches highlighted in the response and DPDP Act context in the issue background.
- Skips images, fonts, media and bodies larger than 2 MB to keep the proxy fast.
- Works fully offline and sends no data anywhere.

## Why it matters

India's **Digital Personal Data Protection (DPDP) Act, 2023** and the **Aadhaar Act, 2016** make careless exposure of these identifiers a real compliance risk. When you test Indian fintech, e-commerce, government or HR applications, this extension shows where they leak.

## Build

Requires JDK 17+.

```bash
./gradlew build        # Linux / macOS / WSL
gradlew.bat build      # Windows
```

The jar is written to `build/libs/indian-pii-detector-1.0.0.jar`. `gradle build` also runs the detection self-tests (`gradle selfTest`).

## Install

1. In Burp, open **Extensions → Installed → Add**.
2. Set **Extension type** to **Java** and select the jar.
3. Browse your target through the Burp proxy, then open the **Indian PII** tab.

## Responsible use

Use this extension only on applications you are authorised to test. Treat any PII it finds as sensitive: values are masked in the UI by default, and you should keep them masked in reports and evidence wherever possible.

## Author

**TheCyberSeal** – cybersecurity services and research
Website: https://www.thecyberseal.com/

Issues and pull requests are welcome.

## License

MIT
