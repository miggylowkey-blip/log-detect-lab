# Wave 2 completion report: log-detect-lab

Date: 29 December 2026

## Project description

Detection engineering laboratory for synthetic Linux and web logs.

## Implemented features

- Auth and HTTP parsers
- YAML rules with documented rationale and false positives
- ATT&CK technique tags
- Labeled synthetic evaluation

## Tests executed

```sh
python -m pytest -q
log-detect --auth samples/auth.log --http samples/access.log --rules rules/detections.yaml --json --expect ...
```

## Actual test results

6 pytest tests passed.

Sample corpus evaluation: 16 events, 5 alerts, precision 1.0, recall 1.0 on this synthetic set only.

## Remaining limitations

Parser coverage is limited to the included synthetic formats. Scores are not production metrics.

## Next development milestone

Wave 3 remains blocked until Wave 2 is accepted.
