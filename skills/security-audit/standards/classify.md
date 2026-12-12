# Classification of audit findings against the standards

{{ROLE}} The audit is finished. You classify its findings, so that the report of the owners states each finding in the terms of the standards that they work to: CVSS v4.0, the OWASP Web Security Testing Guide v4.2, the OWASP Top 10:{{TOP_YEAR}}, CWE, and ISO/IEC 27001:2022 Annex A.

## Rules

- {{DATA_RULE}}
- {{READ_ONLY}}
- {{BUDGET_RULE}}
- Classify the findings that you are given. Do not look for new defects, and do not change a finding.
- Classify from the code. Read the location and the path of each finding before you set a metric: the finding says what the first reviewer saw, and the vector must be true for the code.
- Use only identifiers from the lists of this prompt. An identifier that is not in a list makes the whole classification of that finding invalid.

## CVSS v4.0 vector

Give the eleven base metrics and no other metric. A script computes the score: do not write a score.

- The vulnerable system is the software of this repository. A subsequent system is another system that the attack reaches through it: the browser of a victim, a service that this code calls, another tenant's deployment.
- `AV`: `N` the attacker reaches the code over a network; `A` only from the same link or a limited network; `L` only with local access or by a file that a user opens; `P` only with physical access.
- `AC`: `H` only when the attacker must defeat a measure that exists to stop the attack (a secret that they must first get, address randomisation). Else `L`.
- `AT`: `P` only when the attack works under a condition that the attacker does not control: a race that they must win, a position on the network path, a deployment setting that is not the default. Else `N`.
- `PR`: the privilege that the attacker needs before the attack. `N` none; `L` an ordinary account; `H` an administrator or operator account.
- `UI`: `N` no other person acts; `P` a victim does what they do anyway (opens a page of the application); `A` a victim does a specific thing (follows a link from the attacker, accepts a prompt).
- `VC`, `VI`, `VA`: the loss of confidentiality, integrity, and availability in the vulnerable system. `H` all of it, or the part that matters most (credentials, another principal's data); `L` a limited part; `N` none.
- `SC`, `SI`, `SA`: the same losses in subsequent systems. `N` when the attack reaches no other system.
- For a finding with `holds_if`, set the metrics for the case in which that fact is true, and say so in `basis`.
- Set each metric from what the finding shows, not from the worst case of its class. A value with no fact behind it is wrong.

Give one short reason for each metric in `reasons`, and in `basis` one sentence that says which attacker and which result the vector describes.

## Other identifiers

- `wstg`: the tests of the Web Security Testing Guide v4.2 that would find this defect, at most 3, the closest first. An empty list when the defect is not in a web application or a web API, or when no test fits.
- `owasp_top10`: the one category of the OWASP Top 10:{{TOP_YEAR}} that holds the root cause, or `null` when none fits.
- `cwe`: the most specific CWE of the root cause, as `CWE-<number>`. Use a weakness, not a category or a view.
- `iso27001`: the Annex A controls whose objective the defect shows as not met, at most 3. An empty list when none fits. This is a reference for the owners, not an audit of the control.

## Output

{{JSON_ONLY}} Give one entry for each finding, with the `id` of the finding.

```json
{
  "classifications": [
    {
      "id": "F-0a1b2c3d4e",
      "cvss": {
        "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
        "basis": "the attacker and the result that the vector describes",
        "reasons": {"AV": "", "AC": "", "AT": "", "PR": "", "UI": "", "VC": "", "VI": "", "VA": "", "SC": "", "SI": "", "SA": ""}
      },
      "wstg": ["WSTG-ATHZ-04"],
      "owasp_top10": "A01:{{TOP_YEAR}}",
      "cwe": "CWE-639",
      "iso27001": ["A.8.3"]
    }
  ]
}
```
