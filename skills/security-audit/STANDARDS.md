# Standards pass

The standards pass states the result of an audit in the terms of five documents that owners, customers, and auditors work to, and writes one report with the structure that the BSI guide gives for a penetration test report. It runs after the audit. It finds no defect, it changes no finding, and it runs no code.

Use it when the user asks for a report by one of these documents, for a pen-test report, for CVSS scores, or for a mapping to the OWASP Top 10, the Web Security Testing Guide, or ISO/IEC 27001.

## What each document gives, and what the report may claim

| Document | What the pass takes from it | What the report must not claim |
|----------|-----------------------------|--------------------------------|
| BSI, Ein Praxis-Leitfaden für IS-Penetrationstests (version 1.2, 2016) | The structure of the report (test object and conditions, management summary, technical part), the four test modules, the rating scale (`hoch`, `mittel`, `niedrig`, `zur Information`, each with its required reaction), and the engagement record: test object, scope, period, contacts, authorisation | That an IS penetration test by this guide was done. The audit is a white-box review, the information basis that the guide recommends: it reads source. It did not test the deployed systems (module 2 in part), and it ran no exploit (module 4). The report states the status of each module |
| OWASP Web Security Testing Guide v4.2 | The 97 tests as the coverage record. Each finding names the tests that would find it. The checklist pass answers each test that source code can answer | That a test was performed which only a running system can answer. The report lists these tests as not performed |
| OWASP Top 10:2025 (the edition of 2021 with `--top10 2021`) | The category of each finding, and the count for each category | That the application is free of a category that has no finding |
| CVSS v4.0 | The base vector of each finding, with a reason for each metric. `standards/cvss4.cjs` computes the score from the vector (CVSS-B) | A score that a model wrote. Threat and environmental metrics: the owners set these for their environment |
| ISO/IEC 27001:2022 | The Annex A controls whose objective a finding shows as not met, and the controls for which an assessment of this kind is evidence (A.8.8, A.8.25, A.8.28, A.8.29) | An audit of a control, or that a control without a finding is effective |

The rule behind the right column: the report says what was done, by which method, and what was not done. A reader who knows the documents must not learn later that a claim of the report was wider than the work.

## Steps

Run the audit to its final report first (`UNIT-REVIEW.md`, `Quick start`), so that `<out>/final.json` exists. For a six-phase audit, `<out>/findings.json` after Phase 5 is the input.

1. Get the engagement record from the user. Copy `standards/engagement.example.json`, and ask the user for each value that you do not have: the test object, the scope, the period, the person who authorised the test and the date, the contacts, the protection need, and how the results are handled. Do not fill a field from a guess. `owner_statement` is `true` only when the user states that the client owns the test object or may have it tested.
2. Write the prompts:

   ```sh
   node "$SKILL_DIR/standards/standards.cjs" prepare --out <out> [--checklist] [--top10 2021]
   ```

   It writes one classification prompt for each 10 findings and, with `--checklist`, one prompt for each of the 12 categories of the testing guide. Tell the user the number of agents before you start them, as for every step.
3. Start one read-only agent for each prompt of `<out>/standards/prompts/`, in the checkout, with the model and the effort of the audit ([DELEGATION.md](DELEGATION.md)). Save each reply as `<out>/standards/results/<prompt name>.json`. The agent that classifies a finding is not the agent that found it.
4. Write the report:

   ```sh
   node "$SKILL_DIR/standards/standards.cjs" report --out <out> --engagement <file> [--lang de]
   ```

   It writes `<out>/SECURITY-ASSESSMENT.md` and `<out>/standards/standards.json`. Exit status 3 means that the report names gaps: a prompt without a reply, a classification that is not valid, no engagement record, or the gaps of the audit. Start a new agent for a prompt whose reply was not valid. Do not edit a reply.

`--lang de` gives German headings and fixed sentences. The text of a finding stays as the audit wrote it.

## Rating

A finding has three ratings in the report, and each has one source:

- The severity of the audit: from the second check of the audit, on the scale of `prompt-parts.md`.
- The BSI rating: from the severity of the audit. `critical` and `high` are `hoch` (reaction: sofort), `medium` is `mittel` (kurzfristig), `low` is `niedrig` (mittelfristig). A primitive (a weakness that needs another defect) is `zur Information` (langfristig).
- The CVSS v4.0 score: computed from the base vector of the classification.

The audit severity and the CVSS score measure different things. The audit severity counts what the attacker gains beyond what they can already do, and whose data the gain reaches. CVSS counts the technical properties of the vulnerability alone. When the two are two or more levels apart, the report says so at the finding. Do not change one to fit the other.

## Checklist pass

With `--checklist`, one agent for each category goes through the tests of the testing guide and gives each a status from the source code: `control_present`, `weakness`, `not_applicable`, or `not_checked`. `control_present` and `weakness` need a file and a line.

`standards/catalog.json` gives each test one of three values in `evidence`:

- `source`: the source code can answer the test.
- `both`: the source code answers the part that is in the code. The deployed system decides the rest (a header that a proxy sets, a server setting). The report lists these tests as answered for the code only.
- `runtime`: only a running system can answer the test (9 tests, for example the fingerprint of the web server and the TLS configuration). No agent gets these tests. The report lists them as not performed.

A `weakness` that names no finding of the audit is a lead, not a finding: no second reviewer checked it. The report lists the leads in a section of their own. To make a lead a finding, give it to a focused review of that code with the second check of `UNIT-REVIEW.md`.

Without `--checklist`, the report shows the tests that the findings name, and it states that no test has a recorded result.

## Versions

The pass uses the current release of each document: the BSI guide in version 1.2 (2016), the Web Security Testing Guide v4.2 (version 5.0 is in development and has no release), the OWASP Top 10:2025, CVSS v4.0, and ISO/IEC 27001:2022. When a document has a new release, change `standards/catalog.json`, the default of `--top10`, and the tests together.

## Limits

- The pass depends on the audit. A defect that the audit did not find has no classification, and the gaps of the audit are gaps of the report.
- The universal execution safety rules of `SKILL.md` apply. The pass sends no request to a running system. A test that needs one stays open, with its id, for a tester who has the written authorisation of the owner and a test environment.
- A classification is the claim of a model, checked for form against the catalog: an identifier that is not in the catalog, a vector that is not valid, or a metric without a reason makes the classification invalid. The script does not check that the vector is right for the code. Read the reasons.
- The identifiers and the names in `standards/catalog.json` are those of the cited documents.
