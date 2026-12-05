# Detection rules

Each rule is one file in `sigma/` with these fields:

- `title`, `id`, `status`, `description`
- `logsource` (for example CloudTrail, Falco, Wazuh)
- `detection` (the condition)
- `falsepositives` (known benign cases)
- `tags` including the MITRE ATT&CK technique, for example `attack.t1078.004`
- `level` (severity)

The coverage matrix (rule to technique to test result) will live in `reports/` once Phase 3 starts. Target: at least 15 rules.
