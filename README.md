# log-detect-lab

Detection engineering laboratory for synthetic Linux authentication logs and
web access logs.

## Purpose

Parse synthetic logs, apply documented detection rules, and score the results
against a labeled sample corpus.

## Problem

Security alerts are only useful when the detection logic, evidence, and false
positives are explicit. This lab keeps those pieces together.

## Features

- Auth and HTTP log parsers
- YAML detection rules for threshold, sequence, and match logic
- Alert timeline with MITRE ATT&CK technique tags
- Documented rationale and false positives
- Synthetic labeled evaluation
- JSON or text reports

## Architecture

```text
synthetic logs -> parsers -> events -> rule engine -> alerts -> optional score
```

## Technologies

- Python 3.11+
- PyYAML
- pytest
- GitHub Actions

## Installation

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
```

## Configuration

Rules live in `rules/detections.yaml`. Sample logs live in `samples/`.

## Usage

```sh
log-detect --auth samples/auth.log --http samples/access.log --rules rules/detections.yaml --json \
  --expect ssh_bruteforce ssh_success_after_failures http_unauthorized_burst http_path_traversal http_scanner_ua
```

## Testing

```sh
python -m pytest
```

The suite covers parsers, malformed lines, the labeled sample corpus, a
below-threshold negative case, and CLI scoring.

## Security considerations

- Use only synthetic or authorized logs.
- Sample addresses are documentation ranges.
- This is a detection laboratory, not a production SIEM.

## Limitations

- Parser coverage is limited to the synthetic formats in `samples/`.
- Thresholds are lab values, not production tunings.
- ATT&CK tags are educational mappings.

## Development status

Wave 2 intermediate release. Verified against the included synthetic corpus.

## Future improvements

- Additional log formats
- Time-zone aware HTTP timestamps in reports
- Baseline comparison against a second synthetic corpus
