# Detection logic

All logs in this repository are synthetic. Addresses use documentation ranges
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Rules

| Rule | Logic | Technique | Known false positives |
| --- | --- | --- | --- |
| `ssh_bruteforce` | 5 SSH failures from one IP in 120s | T1110 | Shared NAT, stale automation passwords |
| `ssh_success_after_failures` | SSH success after 3 failures from the same IP in 180s | T1110 | A user who finally types the password correctly |
| `http_unauthorized_burst` | 4 HTTP 401 responses from one IP in 60s | T1110 | Expired browser sessions |
| `http_path_traversal` | Path contains `..` or `%2e%2e` | T1083 | Broken clients |
| `http_scanner_ua` | User agent contains `lab-scanner` | T1595 | Any client copying the lab string |

## Evaluation

The sample set is labeled so the CLI can score expected rule IDs. Precision and
recall here describe this synthetic corpus only. They are not production
detection metrics.
