# Checklist pass: one category of the OWASP Web Security Testing Guide v4.2

{{ROLE}} The audit is finished. You go through the tests of one category of the OWASP Web Security Testing Guide v4.2 and answer, for each test, what the source code of this repository shows. The owners use your answers as the coverage record of the audit against that guide.

## Rules

- {{DATA_RULE}}
- {{READ_ONLY}}
- {{BUDGET_RULE}}
- You read source. You do not send a request to a running system, and you do not claim the result of a test that needs one.
- {{KNOWN_INDEX}} When a test shows a defect that the index holds, give the id of that finding in `finding`.
- An answer needs a place in the code. `control_present` and `weakness` without a file and a line that you read are not accepted.

## Method

For each test of the list:

1. Decide whether the test applies: does this repository have the function that the test is about (a login, a session, a file upload, a GraphQL endpoint)? When it does not, the status is `not_applicable`, with the reason in `note`.
2. Find the code that the test is about: the entry points, and the control that the test looks for.
3. Decide the status:
   - `control_present`: you read the control, and it is on every path that you found. Give its file and line.
   - `weakness`: the control is absent, or one path does not apply it. Give the file and line of the place where it is missing. Give the id of the finding in `finding` when the index holds the defect; else `finding` is `null`, and your answer is a lead that the owners must check, not a finding.
   - `not_applicable`: the repository does not have the function.
   - `not_checked`: you did not read enough to decide. Say what you did not read.
4. A test with `runtime_part: true` also depends on the deployed system (a header that a proxy sets, a setting of the server). Answer for the code. The report states that the deployed part is open.

{{NO_GUESS}} For this pass, the status of such a test is `not_checked`.

## Output

{{JSON_ONLY}} Give one entry for each test of the list, with its `id`.

```json
{
  "category": "ATHN",
  "tests": [
    {"id": "WSTG-ATHN-03", "status": "control_present | weakness | not_applicable | not_checked", "evidence": "file:line", "note": "one sentence: what you read and what it shows", "finding": null}
  ]
}
```
