# ParamHunt
CYTRIX ParamHunt v2.0 is a cybersecurity tool designed to discover hidden or undocumented parameters in websites and web applications.
# 🔍 CYTRIX ParamHunt v2.0

**Hidden Parameter Discovery & Web Application Security Assessment**

Developed by **CYTRIX**

ParamHunt is a Python-based security assessment tool designed to
identify undocumented web application parameters during authorized
security assessments, internal audits and educational exercises.

## Features

- Multi-signal response analysis
- Dynamic baseline awareness
- Differential response testing
- JavaScript endpoint analysis
- Query, form and JSON parameter support
- Weighted confidence scoring
- Structured JSON reporting
- Rate-limit awareness
- Colour-coded terminal output

## Technology Stack

- Python 3
- HTTPX
- Rich
- Asyncio
- JSON

## Detection Capabilities

| Signal | Description |
|--------|-------------|
| Reflection | Identifies reflected input |
| Status Change | Detects HTTP status differences |
| Location Header | Identifies redirect changes |
| Content Type | Detects response format changes |
| Structural Analysis | Identifies response structure differences |
| Length Delta | Measures response size differences |
| Time Delay | Identifies response timing variations |

## Confidence Levels

| Level | Score | Description |
|-------|-------|-------------|
| HIGH | 5.0 and above | Strong evidence |
| MEDIUM | 2.5 to below 5.0 | Moderate evidence |
| LOW | Below 2.5 | Limited evidence |

Confidence scores indicate potential parameter recognition.
Every finding requires manual verification.

## Example Report

```json
{
  "version": "2.0",
  "endpoints_tested": 12,
  "params_tested": 150,
  "elapsed_seconds": 42.3,
  "hits": [
    {
      "param": "category",
      "location": "query",
      "confidence": "high",
      "score": 7.0
    }
  ]
}
```

## Use Cases

- Authorized penetration testing
- Internal application security audits
- Bug bounty programs within approved scope
- Cybersecurity education
- Capture The Flag competitions
- Application development and quality assurance

## Limitations

- Dynamic applications may produce false positives.
- Some parameters require specific application values.
- Nested JSON parameters have limited support.
- GraphQL, WebSocket and gRPC are unsupported.
- Findings require independent verification.
- Parameter discovery does not establish a vulnerability.

## Responsible Use

This project is intended for lawful and authorized security
research only.

Only assess systems you own or have explicit written permission
to test.

Users are responsible for complying with applicable laws,
organizational policies and bug bounty program rules.

## Author

**CYTRIX**

GitHub: [Samfx1](https://github.com/Samfx1)

## License

MIT License

---

Developed by CYTRIX for responsible cybersecurity research.
