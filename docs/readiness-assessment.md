# Evidence readiness assessment

`ap2-evidence assess FOLDER` verifies every evidence bundle in a folder, as `ap2-evidence verify FOLDER --link-payments` does, and writes up the result as an answer to one question: if a customer disputes one of these agent payments months from now, will the evidence your system keeps be enough, and what do you have to change now while you still can?

It is meant to be run before launch, over a folder of sandbox or test transactions that your system produced and stored the way it will store production evidence. Evidence problems usually come to light 30 to 120 days after the purchase. By then a key may have rotated, a receipt may never have been kept, and a withheld part of a mandate cannot be recovered. The assessment finds those problems while they can still be fixed.

The output is written for two readers. A payments or disputes lead reads the overall statement, the answers and the fix list. An engineer turns each finding into a ticket: every finding names the check IDs behind it, the files that show it, and who can change it.

## Run it

Put one bundle file per transaction in a folder (`ap2-evidence pack` makes them; see [getting-evidence-in.md](getting-evidence-in.md)). Get the public keys of the mandate issuer, the merchant and the payment processor from those parties, not from the bundles, and put them in a trusted-keys file. Then:

```bash
ap2-evidence assess sandbox-evidence --trusted-keys keys.json
```

For a page to hand on or print:

```bash
ap2-evidence assess sandbox-evidence --trusted-keys keys.json --format html --out assessment.html
```

`--format` is `text` (default), `md`, `html` or `json`. `--out FILE` writes the assessment to `FILE` and prints one line on stderr, for example `wrote assessment.html (NOT READY)`. An existing `FILE` is replaced, as with `verify --out`, but never an input file of the run: `--out` naming a bundle in the folder, a key file or any other input is refused before anything is written (compared by real path, and on Windows without regard to case).

The options that change verification are those of a batch `verify` run, mean the same and are passed to it unchanged: `--trusted-keys` and the role keys (`--issuer-key`, `--merchant-key`, `--processor-key`), `--require-pinned`, `--at`, `--skew`, `--expect-agent-key`, `--expect-merchant-id`, `--require-constraint`, `--expect-checkout-aud`, `--expect-payment-aud`, `--recursive`, `--exclude PATTERN`, `--link-payments` / `--no-link-payments` (only one of the two) and `--jobs N`. Options that describe one transaction (`--expect-checkout-id`, `--expect-total`, `--prior-total`, `--prior-uses`, nonces) are refused, as in a batch run; nonces are read from each bundle's `expected` member. `--skew` is at most 86400 seconds (one day); when it is not the default of 300, the statement says so in every format.

`python -m ap2_evidence.assess FOLDER ...` is the same command.

### Reading the bundles together

`assess` reads the bundles of the folder together by default, as `verify FOLDER --link-payments` does ([linking-payments.md](linking-payments.md)). `verify` does not: there the default stays off, so that a batch run gives each bundle the report it would get alone.

The reason for the different default: a readiness assessment is about one system's stored evidence, and the folder is exactly the set of payments that belong together. Reading them together is what finds a payment mandate or checkout paid twice and a budget exceeded across payments, which no single bundle can show. Add `--no-link-payments` to verify every bundle on its own; the assessment then says so in its scope, answers the set-level question with "Cannot tell" for every bundle, and its "cannot tell" section says that nothing was checked across bundles.

The folder is a lower bound of the payments made under a mandate: payments that are not in it are not seen. So a budget or use limit can be shown exceeded by the payments in the folder, never shown respected, and a mandate with such a limit stays `INCOMPLETE` (PM39 is still not verified).

`--jobs N` verifies the bundles in N processes; the assessment is the same.

### Exit code

The worst-verdict rule of a batch run, so that the command can gate a release pipeline:

| Exit code | When |
| --- | --- |
| 0 | Every bundle is VERIFIED (also when the statement is "Ready with gaps"). |
| 1 | At least one bundle is FAILED (and every file could be assessed). |
| 3 | At least one bundle is INCOMPLETE, none FAILED, every file could be assessed. |
| 2 | A file in the folder could not be assessed (the assessment is still written), or there is nothing to assess, or the command line is wrong (one line on stderr, no assessment). |

Nothing to assess is an error, like every other error of the tool: one line on stderr (`ap2-evidence: error: nothing to assess: ...`), exit code 2, and no document on stdout. That covers an empty folder, a folder whose `.json` files are all plainly not bundles or all left out with `--exclude`, a folder in which no file could be read, and a path that does not exist. A file given instead of a folder is assessed when it is an evidence bundle (an assessment of that one bundle); any other file (a text file, a keys file, a report) is an error.

### Files in the folder that are not assessed

Every `.json` file in the folder (and its subfolders with `--recursive`) is one of four kinds:

| Kind | Which files | Effect |
| --- | --- | --- |
| Assessed | Files with a `bundle_version` member that could be read. | Counted, with their verdict. |
| Not assessed | Files that could not be read (not JSON, empty, larger than 8 MiB, not UTF-8), and JSON objects without `bundle_version` that look like a bundle: they have a `checkout_mandate`, `payment_mandate`, `checkout_receipt` or `payment_receipt` member, or a member whose name is close to `bundle_version` (`bundleVersion`, `bundle-version`, ...). | Listed by name with the reason in the scope and the appendix, counted in the overall statement in words ("... and 1 further file in the folder could not be assessed"), and they make the statement **Not ready**: "No defects found" and "Ready with gaps" are never given while such a file is in the folder. The exit code is 2. |
| Ignored | JSON that is plainly not an evidence bundle: an array, a string or a number, or an object without `bundle_version` and without any of the four artifact members, for example a keys file, a report, a batch summary or an earlier assessment. | Listed by name in the scope ("Ignored"); they do not change the statement. |
| Left out | Files matching `--exclude PATTERN` (`*` and `?` wildcards, matched against the file name and against its path inside the folder, without regard to case; repeatable). | Not read; listed by name in the scope ("Left out on purpose"); they do not change the statement. |

So a bundle whose `bundle_version` was lost, or that a storage step wrote under another name, cannot drop out of an assessment unnoticed; to leave a file out on purpose, name it with `--exclude`. `verify FOLDER` sorts the files the same way: a file that is not assessed is a row with verdict `ERROR` and exit code 2, an ignored file is listed after the summary, a left-out file is listed as left out.

## What it contains

Every format has the same eight sections in the same order.

1. **Scope**: how many bundle files were found and from where, how many could be assessed and how many distinct payments they hold, the files that were not assessed (with the reason), ignored or left out, when they were verified, with which tool and AP2 version, for each role (mandate issuer, merchant, payment processor) how many pinned keys were given and in how many bundles that role's signatures were checked with a pinned key, only with a key from inside the bundle, or not at all, whether the bundles were read together, and the options (including `--skew` when it is not the default). Keys themselves are not printed.
2. **Overall statement**: one of four fixed statements, with the rule that chose it.
3. **Readiness questions**: sixteen questions, each answered Yes, No, Partly, Cannot tell or Does not apply, with the number of bundles behind the answer, a note where the answer needs one (always printed right under the answer), the checks that decide it, the checks that made a bundle no or cannot tell in this run, and up to two example files.
4. **Findings**, ranked by the number of bundles affected: one entry per root cause, headed by what was found in plain words, then the check ID and title, the number of bundles, example files, what the check expects in plain words, what is wrong, what it means in a dispute, who can fix it, what to change, and the next step the verification report gives for it.
5. **Fix list** in three groups. Each item reads on its own: the finding (`F1`, `F2`, ...), its checks and the number of bundles, what was expected, what was found (one sentence), what to change and who can change it, or the next step when nothing has to change. Findings with one cause the tool can name are one item, and the items of the first group are ordered by what to do first (see *Fix list order*).
6. **What this assessment cannot tell**. Always present, in every format.
7. **Words used in this assessment**: open mandate, closed mandate, checkout mandate, payment mandate, receipt, disclosure, withheld, pinned key and the three verdicts, in plain words. Always present, in every format.
8. **Appendix**: one line per bundle with its verdict, what its receipts say (VERIFIED bundles only), where its keys came from and its root causes.

There is no score and no percentage. Counts are counts of the files in the folder and, where the bundles were read together, of the distinct payments they hold.

## The overall statement

The rule, exactly as the assessment prints it:

1. **Nothing to assess** if no evidence bundle could be read. On the command line this is an error (see *Exit code*); the label exists for the JSON form built through the Python API.
2. Otherwise **Not ready** if at least one file is FAILED or INCOMPLETE, or at least one file in the folder could not be assessed (see *Files in the folder that are not assessed*). The statement says how many, in files and in distinct payments: "Not ready: 17 of 25 files, holding 14 of 19 distinct payments, could not be defended with the evidence as stored", followed by "; 1 further file in the folder could not be assessed (listed in the scope)" when there are such files. When files that could not be assessed are the only reason, the statement leads with them: "Not ready: 1 file in the folder could not be read or assessed as evidence (listed in the scope), and count as not defended. The evidence of the 3 files that could be read (3 distinct payments) held."
3. Otherwise **Ready with gaps** if at least one finding is in the group "Should fix".
4. Otherwise **No defects found in this sample**, with the number of files and distinct payments ("No defects found in this sample (20 files, 1 distinct payment)"). Findings in "Worth knowing" do not change the statement.

With `--no-link-payments` the statement itself says that the files were read one by one and the payments were not compared ("No defects found in this sample: the evidence of all 3 files held when each was read on its own. The files were read one by one (--no-link-payments), so the payments were not compared: ..."), so that a folder whose linked run fails is never headed "No defects found" without that sentence.

A file is not always a payment. With the bundles read together, the files are grouped into payments by the one rule of the checks across bundles ([linking-payments.md](linking-payments.md), *One payment*): each linked report's `payment_group` names its payment, and the assessment's counts, LK01, LK03, LK04 and the summary of `verify --link-payments` all use these groups, so they cannot differ. An identical copy, the same mandates and receipts compared by their signed contents, the same closed payment mandate with the same receipt, a receipt for the same payment id or a receipt without one, and a retry of the same checkout and amount with the same payment id are one payment; a declined receipt is never one payment with a successful one. Where the receipts leave open how many payments some files show (receipts without a payment id for one checkout, one payment id for different checkouts or amounts), the count is printed as a range with the reason, in the statement and in the scope ("Ready with gaps: the evidence of all 2 files, 1 or 2 distinct payments (receipts without a payment id cannot tell whether a checkout was paid once or more than once; counted as 1, a lower bound: not shown to be 1) held, ..."); JSON `overall.payments` is the lower bound, `overall.payments_max` the upper end and `overall.payments_uncertain` the reasons. A count that is certain, as in the sample below, has no range. A file the checks across bundles could not identify (`identity_unreadable`) is named in the first sentence of the statement (JSON `overall.unidentified`). A distinct payment counts as not defended when none of its files is VERIFIED. With `--no-link-payments` copies are not looked for, and the statement says so instead of giving a number of distinct payments.

## How the answers are derived

### From bundles to an answer

Each question is answered from the bundles that could be read. First every bundle is put in one of four classes for that question: yes, no, cannot tell, or does not apply. Then:

| Answer | When |
| --- | --- |
| Does not apply | The question applies to no bundle. |
| Yes | Every bundle it applies to is yes. |
| No | No bundle is yes, and at least one is no. |
| Cannot tell | Every bundle it applies to is cannot tell. |
| Partly | At least one bundle is yes, and at least one is no or cannot tell. |

### One bundle

Unless a question says otherwise, its checks are read like this for one bundle:

- PASS is yes.
- WARN is yes, except for the warnings the question names, which are no.
- FAIL is no, except when the report marks it as a consequence of another failure (see *Root causes* in [output-formats.md](output-formats.md)); then it is cannot tell, because the check ran on data shown to be altered.
- A required check that was skipped (SKIP) is cannot tell, except for the skip reasons the question names, which are no.
- A check that was skipped because it does not apply (not required), or because the document it reads is not in the bundle (`missing_artifact`), is left out. Missing documents are counted once, by the first question.

The bundle is no if any of its checks is no, else cannot tell if any is, else yes. If no check counted, the question does not apply to that bundle.

### The questions

Every one of the 86 checks decides at least one question, and so do the checks across bundles LK02, LK03 and LK04 (a test keeps it so). LK01, a copy of the same payment in another file, is never a defect; it appears only as a finding in "Worth knowing". The question with scope `set` (`single_use`) is about the folder as a whole; it is still counted bundle by bundle.

| ID | Question | Checks | How a bundle is read, where it differs from the rule above |
| --- | --- | --- | --- |
| `artifacts_kept` | Is every artifact kept (both mandates and both receipts)? | B01, B02 | Yes if B02 passed; no if a document is missing (B02) or the bundle is not readable (B01). |
| `receipts_signed` | Is every kept receipt a signed receipt, with the required fields, from the expected party? | CR01-CR03, CR07, PR01-PR03, PR07 | An unsigned receipt (`unsigned_receipt`) and a receipt issued by an unexpected party (`issuer_mismatch`) are no. A receipt whose signature could not be checked is cannot tell. |
| `mandates_intact` | Are the mandates and the merchant's checkout intact as signed? | CM01-CM08, CM10-CM13, CM20, CM21, CM30, CM32, CM33, PM01-PM08, PM10-PM13, PM20, PM21, B03 | |
| `issuer_key_pinned` | Were the mandate issuer's signatures verified with a key you pinned (one you hold outside the evidence)? | CM03, PM03 | Yes if every such check used a pinned key and the signature verified with it; no if one used a key from inside the bundle, or no key was available (`no_key`, `x5c_unsupported`, or `key_not_pinned` with `--require-pinned`); cannot tell if a pinned key was used but the signature did not verify with it, or if the check did not get that far. A pinned key under which the signature does not verify is never counted as yes. The answer then has a note: how many bundles, and that the key you pinned for that role does not match the key that signed these files, so check first that you pinned the right key. |
| `merchant_key_pinned` | The same for the merchant. | CM32, CR02 | As above. |
| `processor_key_pinned` | The same for the payment processor. | PR02 | As above. |
| `limits_visible` | Are the limits the user set visible in full, with no part of a mandate withheld? | CM22, PM22, CM34, CM35, PM31, PM33, PM34 | CM22 and PM22 by the rule above (`withheld_claim` is no). The other checks count only with the reasons `none_revealed`, `item_not_revealed`, `reference_unverifiable_withheld` or `issuer_jwt_form_with_withheld`, which are no (cannot tell when the result is a consequence). |
| `within_limits` | Does each payment stay within the limits of its mandate? | CM17, CM18, CM34, CM35, PM17, PM18, PM32-PM39, LK04 | A FAIL with `none_revealed` or `item_not_revealed` is cannot tell (the bundle shows too little to decide); `item_not_acceptable` (an item that is not allowed while every allowed item is shown) is no. PM39 is left out when the payment history was missing; `cumulative_checkable` counts that. LK04 counts only when it FAILED: the earlier payments in the folder already exceed a budget or use limit. Its PASS is left out, because the folder is a lower bound. |
| `links_hold` | Do the links between the artifacts hold (mandate binding, checkout hash, transaction id, payment reference, receipt references, amount and payee)? | CM09, PM09, CM31, PM30, PM31, XC01-XC04, CR04, PR04 | The warnings `agent_key_differs`, `issuer_key_differs` and `payee_details_differ` are no. |
| `order_consistent` | Is the order of events consistent? | CM16, PM16, CM19, PM19, CR06, PR06 | CM19 and PM19 count only when `--at` was given. |
| `single_use` | Across the bundles of the folder, was each payment mandate and each checkout used for one payment only? | LK02, LK03 | Scope `set`, answered from the bundles read together. No if the payment processor reports success for two payments under one closed payment mandate (LK02 `closed_mandate_reused`) or for one checkout (LK03 `checkout_paid_twice`, and `checkout_paid_twice_elsewhere` for a bundle whose own authorisation shows no payment for a checkout that others paid twice); cannot tell if a mandate or checkout appears again with receipts that do not show a second completed payment (a WARN of either, also when its receipts were checked only with keys from inside the bundles), if one payment id is given to different payment authorisations (LK01 `payment_id_reused`), if the bundle could not be identified (`identity_unreadable`), and for a PASS of a bundle that could not be compared with a file the linker could not identify (`linked.not_compared`); yes if no other bundle in the folder shows a second use. With `--no-link-payments` every bundle is cannot tell. Payments that are not in the folder are not seen. |
| `cumulative_checkable` | Could cumulative limits (budget, number of uses) be checked? | PM39, LK04 | Does not apply when the mandate sets no budget or use limit; yes when PM39 was evaluated; no when no history was available (`history_needed`, `cumulative_unverifiable`). In an assessment the history cannot be supplied on the command line (it describes one transaction). With the bundles read together, LK04 checks the limit against the earlier payments in the folder, a lower bound: a limit they already exceed is yes (it is shown exceeded, and `within_limits` is no), a limit they do not exceed is cannot tell (it can never be shown respected). The answer then has a note saying so. Without linking, a mandate with such a limit is always no. |
| `aud_nonce_match` | Do the audience (aud) and nonce of each mandate match values you expected? | CM14, CM15, PM14, PM15 | No expected value given is cannot tell. A mandate that names no audience or carries no nonce (`aud_missing`, `nonce_missing`) is no. A value that matches is yes, also when it came from the bundle's own `expected` member; the answer then carries a note, printed right under it, that says in how many bundles and for which values (`checkout.aud`, `checkout.nonce`, `payment.aud`, `payment.nonce`) the comparison was only with the bundle's own `expected` member. Such a match shows only that the mandate agrees with what was stored with it. Nonces can only come from the bundles in an assessment; give `--expect-checkout-aud` and `--expect-payment-aud` to compare the audience with your own values. |
| `expectations_met` | Does the evidence match the values you said to expect (agent key, checkout id, merchant id, total, required limits)? | EX01-EX05 | Does not apply unless such values were given on the command line. |
| `payments_completed` | Do the authentic receipts show each payment as completed (no declined payment, no receipts that disagree)? | CR05, PR05 | Answered for VERIFIED bundles only, because what the receipts say counts only when the evidence holds (as in a batch summary). Outcome `success` is yes, `declined` and `conflicting` are no, `unknown` is cannot tell; a bundle without a Payment Receipt is left out. |
| `sdk_receipt_form` | Do the receipts use the form of the official AP2 SDK (not the earlier prose form)? | CR03, CR04, PR03, PR04 | No if a receipt uses the prose fields (`prose_receipt_form`) or its `reference` hashes the prose way; yes if its reference is in the SDK form; cannot tell if the reference check did not pass. Both forms are accepted by the verifier (see [spec-notes.md](spec-notes.md), section A), so this is information, not a defect. |

Question IDs, the answer words, the statement labels and the group names are part of the output contract, like check IDs. They are defined once, in `ap2_evidence/assess.py` (`ANSWERS`, `STATEMENT_LABELS`, `GROUP_LABELS`, `QUESTIONS`).

## Findings and the fix list

### Root causes, not symptoms

A finding is one root cause, counted once per bundle. For each bundle the assessment takes:

- every FAIL that the report does not mark as a consequence of another failure (consequences are folded into their root and counted under "Consequences folded in");
- every required SKIP that is not blocked by another check, except that the other checks of a document that is not in the bundle follow from B02, which names the missing document (one finding per missing document);
- every WARN, except a declined receipt that counts, which is reported as an outcome;
- each role whose signatures were checked only with keys from inside the bundle;
- a declined payment or receipts that disagree (from the report's outcome);
- with the bundles read together, the results of the checks across bundles (LK01-LK04) that are FAIL or WARN. These findings have scope `set` and are built for the folder, not bundle by bundle: one LK01 finding lists the copies of each payment (and says how many of those files are FAILED or INCOMPLETE on their own); one LK01 finding each lists the files with a payment id given to different payment authorisations (`payment_id_reused`), with receipts for one payment id that report different outcomes (`receipt_outcome_differs`), and the bundles the linker could not identify (`identity_unreadable`); one LK02 or LK03 finding per set of related files with the same result names the files in roles (see below); one LK04 finding per reason lists the bundles whose limit the folder shows exceeded, and one the bundles whose limit depends on how many payments some files show (`count_uncertain`).

Missing keys for the mandate issuer are one finding even when both mandates (CM03, PM03) report them. Findings from different bundles are merged when they have the same key, for example `PM32:amount_above_max`, `B02:missing_artifact:payment_receipt`, `KEY:key_from_bundle:payment_processor` or `OUTCOME:declined`. A signature that did not verify under a key you pinned has its own key (`CM03:signature_invalid:pinned`), because its first sentence differs. They are ranked by the number of bundles affected, then by group, then by check ID, and numbered `F1`, `F2`, ... in that order (the numbers are positions in one assessment, the keys are stable). A finding is headed by what was found, in plain words (JSON `headline`: the first sentence of what is wrong, or for a key mismatch "The key you pinned for the ROLE does not match the key that signed these files"), and the check ID and technical title follow on the next line.

### What each finding says

- **Expected**: what the check expects, in plain words (`PLAIN_TITLES` in `ap2_evidence/checks.py`), for example "The amount is within the user's limit" for PM32.
- **What is wrong** and **What to do next (from the reports)** are the plain sentence and the next step that the verification report uses for that check and reason code (`docs/checks.md`, "Reason codes in plain words"), so the two documents cannot drift apart. The report's version names the concrete figures of one bundle; the assessment uses the general wording. When a signature of the mandate issuer, merchant or payment processor did not verify under a key you pinned, "What is wrong" starts with "The key you pinned for the ROLE does not match the key that signed these files: check that you pinned the right key", because a wrong keys file is the most common cause, and says that otherwise the file was changed after it was signed.
- **In a dispute**: for a FAIL, that a bundle with this result is FAILED and cannot be used to show the payment was authorised, followed by the report's own sentence on whose claim it undermines, where there is one; for a required SKIP, that the bundle is INCOMPLETE until the missing part is supplied; for keys from inside the bundle, that the signatures show only that the file agrees with itself. These sentences state what was observed and its possible causes; they do not attribute intent (a changed file can come from a person, a program that rewrote it, or damage in storage).
- **What to change** and **Who can fix it**: what the team that builds or runs the system has to change so that the result does not occur again, and who can change it, from the table "What to change, and who can change it" in `docs/checks.md` (`FIXES` and `CHECK_FIXES` in `ap2_evidence/checks.py`), one entry for every reason code that can become a finding, with overrides for checks where the same code has another cause. `ap2-evidence explain CHECK_ID` prints the same lines. Only a reason code without an entry falls back to "Find out which part of your system produced this result and correct it before launch".
- A finding for keys from inside the bundle also says that with `--require-pinned` those signatures are not accepted and the finding moves to "Must fix before relying on this evidence".

### Findings across bundles

A finding of LK02 or LK03 names the files of its set in roles:

- **Payments**: the files whose own Payment Receipt counts and reports success. Copies of one payment are joined with `=` (`a.json = b.json`), so that the payments that conflict are plain to see.
- **Other files**: the files that share the payment authorisation or the checkout but are not a payment of their own, because their Payment Receipt is missing, does not count, or does not report success. They are never described as paid.

Files whose receipts give the same payment id are one payment, also under two different closed mandates for the same checkout and amount (a processor that deduplicates two authorisations of one checkout does that), and are joined with `=` too; for a different checkout or amount they are counted once as well, but that is a finding of its own in "Should fix" (LK01 `payment_id_reused`). A bundle for a checkout that other bundles paid twice, whose own authorisation shows no payment (LK03 `checkout_paid_twice_elsewhere`, a warning), is one of the other files of that LK03 finding, not a finding of its own; and when LK03 FAILs for a set, an LK02 warning of the same files is part of that finding (its checks are then LK03 and LK02). A verification report of such a file says the same: the failed LK03 of a file that holds one of the payments, or a copy of it, ends with "The payments for this checkout are in ...", and the warning of a file with no payment of its own says that it does not show a payment of its own.

### Groups

| Group | Rule |
| --- | --- |
| Must fix before relying on this evidence | The finding makes at least one payment FAILED or INCOMPLETE (every FAIL and every required SKIP root cause, including a FAIL across bundles: LK02, LK03, LK04). |
| Should fix | The payments can still be VERIFIED, but the evidence is weaker than it should be: signatures checked only with keys from inside the bundle, or a warning that points to a defect. That includes every warning across bundles that rests on a grouping the receipts leave open, because then the number of payments is not shown, only a lower bound: receipts without a payment id for one checkout (LK03 `checkout_payment_repeated`, and the count is printed as a range, "1 or 2 distinct payments"), a payment id given to different payment authorisations (LK01 `payment_id_reused`), two receipts with one payment id that report different outcomes (LK01 `receipt_outcome_differs`), a budget or use limit that depends on the count (LK04 `count_uncertain`), a bundle the linker could not identify (LK01 `identity_unreadable`; the statement then names the file first), and a mandate or checkout presented again (LK02, LK03) when the receipts involved were checked only with keys from inside the bundles. So the statement is at best "Ready with gaps", never "No defects found in this sample", while any of these is in the folder, and the single-use question answers "Cannot tell" for those bundles. With `--require-pinned`, bundle keys become a required SKIP and move to the first group; the finding's text says so. |
| Worth knowing | Information that needs no change to the evidence: a declined payment, receipts that disagree, an accepted older receipt form (`prose_receipt_form`), a variant token spelling (`typ_variant`), a checkout not in UCP form (`not_ucp`), and the warnings across bundles whose grouping is certain: copies of a payment in several files and the same payment presented again with the same payment id (LK01), a mandate or checkout presented again without a second completed payment (LK02, LK03; often a retry after a decline) when the receipts carry payment ids and were checked with keys you pinned. These findings give the next step, not a change. |

### Fix list order

In "Must fix before relying on this evidence", the items are listed in the order to work on them, and the fix list states the rule: first the causes that can explain other findings (a key you pinned that does not match the key that signed, a key that could not be used, then a document that was not kept), then the others by the number of bundles affected. The signatures that do not verify with the keys you pinned (for any role) are one item, which lists every check with its number of bundles and the number of bundles in all, because one cause, a wrong keys file or files changed after signing, explains them all; the findings stay separate in section 4. The heading then counts both ("14 findings in 10 items"). The other groups follow the ranking of the findings. JSON: `fix_list[].order` is the rule (null for the other groups) and each item has `findings`, every finding it covers.

When only another party can make the change (the agent provider, the merchant, the payment processor, the mandate issuer), the item says so plainly after "Who can change it": "Nothing can be changed on your side (in the evidence you store or in how you run the verifier) except asking the agent provider to change it."

The fix list prints, after each group's name, only the parts of that rule that the group holds in this assessment (for example "Should fix (2): the payments can still be VERIFIED, but the evidence is weaker than it should be: warnings that point to a defect"); the JSON `fix_list[].rule` is the same text. Every finding appears in exactly one group of the fix list.

## JSON

`--format json` is fixed by `src/ap2_evidence/schemas/assessment.schema.json` (installed with the package; `assessment_version` "1"). Top-level members: `assessment_version`, `tool`, `ap2_spec`, `generated_at`, `exit_code`, `worst_verdict`, `scope`, `overall`, `glossary`, `answer_rule`, `bundle_rule`, `questions`, `findings`, `fix_list`, `cannot_tell`, `verifier_limits`, `bundles`. `overall` has `payments` and `payments_not_defended` (distinct payments, null with `--no-link-payments`) and `not_assessed` (files that could not be assessed) next to `not_defended` and `total` (files). Each finding has `expected`, the plain wording of what its check expects (null for findings without a check), and `headline`, what was found in plain words. `scope.options.skew_seconds` is the clock skew used.

Each question and each finding has a `scope`. `bundle` items are derived bundle by bundle. `set` items are about the folder as a whole and come from the checks across bundles: the question `single_use` and the findings from LK01-LK04 (a set-level finding lists every bundle involved in `bundles`; its `check_id` is the LK check). They use the same members as the other items. `scope.linking` says how the bundles were read: `enabled` (true unless `--no-link-payments`), `shared_open_mandates` (null when not linked), `bundles_sharing`, `findings` (distinct FAIL or WARN results across bundles) and `cumulative_checked` (bundles whose budget or use limit LK04 checked). `scope.options.link_payments` records the option.

Apart from `generated_at`, the output is the same every time for the same files, keys and options.

## Untrusted strings

The assessment prints no value from inside the evidence: no merchant name, no amount, no free-text note. The only strings that do not come from the tool itself are file and folder names and the error message of a file that could not be read. They are treated like token values in the verification report ([output-formats.md](output-formats.md), *Untrusted values*): control characters, ANSI sequences and bidirectional overrides are made visible as escapes; Markdown metacharacters are escaped and links put in code spans; HTML is escaped and never placed in an attribute, and the page loads nothing (`default-src 'none'`). In the text format only the title, the `OVERALL:` line and the section headings start at column 0, each file name in the appendix is on a line of its own, and a wrapped line that would start like one of the assessment's own labels is prefixed with `| `.

## Sample

`ap2-evidence demo --sample-folder sample` writes a folder to try this on: twelve bundles of one merchant, user and agent in `sample/evidence`, signed with one set of throwaway keys made for this folder, and their public keys in `sample/trusted-keys.json` (next to the evidence, so that no run counts it as a file of the folder). It never replaces existing files unless `--force` is given, and `sample/README.txt` says what each file shows:

| File | What it shows |
| --- | --- |
| `01_payment.json` | a good payment of USD 49.00 for checkout `sample-checkout-0001` |
| `02_payment_copy.json` | a byte-for-byte copy of 01: the same payment stored twice |
| `03_payment_presented_again.json` | the same payment presented again: the agent's approval of the same checkout signed anew, with the payment processor's receipt for the same payment id |
| `04_second_payment_same_checkout.json` | a second payment for the checkout of 01, under a new approval, with its own payment id |
| `05_payment.json` | a good payment of USD 75.00 for another checkout |
| `06_over_limit.json` | a payment of USD 250.00 where the user allowed at most USD 200.00 per payment |
| `07_missing_receipt.json` | a payment whose Payment Receipt was not kept |
| `08_tampered.json` | a payment whose checkout mandate was changed after signing (another allowed merchant) |
| `09_declined.json` | a payment the payment processor declined |
| `10_budget_payment_1.json` | first payment (USD 120.00) under a second mandate with a USD 300.00 budget |
| `11_budget_payment_2.json` | second payment (USD 150.00) under that budget: USD 270.00 |
| `12_budget_payment_3.json` | third payment (USD 90.00) under that budget: USD 360.00, over the budget |

```bash
ap2-evidence demo --sample-folder sample
```

```bash
ap2-evidence assess sample/evidence --trusted-keys sample/trusted-keys.json
```

Abridged (`...` marks lines left out; on Windows the file names are printed with `\`):

```text
AP2 evidence readiness assessment (ap2-evidence 0.2.0.dev0, AP2 v0.2)
=====================================================================
OVERALL: NOT READY
  Not ready: 10 of 12 files, holding 8 of 10 distinct payments, could not be defended with the
  evidence as stored.

1. Scope
--------
  Bundles: 12 files from sample/evidence: 12 verified, 0 could not be assessed. They hold 10
  distinct payments: copies of one payment in several files are counted once.
  ...
  Verdicts: VERIFIED 2, FAILED 7, INCOMPLETE 3, could not be assessed 0. Worst: FAILED (exit code
  1).
  ...
  Q11 Across the bundles of the folder, was each payment mandate and each checkout used for one
      payment only?
      Answer: Partly (yes 8, no 4, cannot tell 0, does not apply 0; 12 bundles read)
      Checks: LK02, LK03
      Decided by: LK03
  ...
  Q12 Could cumulative limits (budget, number of uses) be checked?
      Answer: Partly (yes 1, no 0, cannot tell 2, does not apply 9; 12 bundles read)
  ...
4. Findings (8, ranked by the number of bundles affected)
---------------------------------------------------------
  ...
  F1 [Must fix before relying on this evidence] One checkout was paid 2 times, under separate
                                                payment authorisations, and the payment processor
                                                reports each payment as successful.
      Check: LK03 Checkout paid only once
      Bundles: 4 of 12 (sample/evidence/01_payment.json, sample/evidence/02_payment_copy.json,
      sample/evidence/03_payment_presented_again.json and 1 more, see the appendix)
      Expected: Each checkout was paid only once.
      What is wrong: One checkout was paid 2 times, under separate payment authorisations, and the
      payment processor reports each payment as successful. Payments for this checkout (each a file
      whose own Payment Receipt counts and reports success; files of one payment, copies or receipts
      for the same payment id, are joined with =): sample/evidence/01_payment.json =
      sample/evidence/02_payment_copy.json = sample/evidence/03_payment_presented_again.json;
      sample/evidence/04_second_payment_same_checkout.json.
  ...
  F3 [Worth knowing] 3 files are copies of 1 payment.
      Check: LK01 Same payment in other files
  ...
5. Fix list
-----------
  ...
    - F1 (LK03; 4 bundles): expected: each checkout was paid only once.
      Found: One checkout was paid 2 times, under separate payment authorisations, and the payment
      processor reports each payment as successful.
      What to change: Make sure that a checkout can be paid only once: refuse, or flag for review, a
      second payment authorisation for a checkout that was already paid.
      Who can change it: the agent provider and the payment processor. Nothing can be changed on
      your side (in the evidence you store or in how you run the verifier) except asking them to
      change it.
  ...
8. Appendix: one line per bundle (12)
-------------------------------------
  - sample/evidence/01_payment.json
      FAILED; keys pinned; root causes: F1, F3 (LK01, LK03)
  ...
  - sample/evidence/05_payment.json
      VERIFIED; receipts say success; keys pinned; root causes: none
  ...
  - sample/evidence/09_declined.json
      VERIFIED - PAYMENT DECLINED; keys pinned; root causes: F8 (PR05)
  ...
  - sample/evidence/12_budget_payment_3.json
      FAILED; keys pinned; root causes: F2, F6 (LK04, PM39)
```

The command exits with 1. Twelve files hold ten distinct payments: 01, 02 and 03 are one payment (a byte copy, and the same checkout and amount approved again with a receipt for the same payment id), and every count of the assessment, of LK01 to LK04 and of the batch summary comes from that one grouping. 04 is a second payment for the same checkout, with its own payment id, so all four files are FAILED by LK03 (taken alone, each of them is VERIFIED). 10 and 11 stay INCOMPLETE: the folder shows their budget not exceeded, which is a lower bound and not a proof. 12 takes the payments under the budget mandate over USD 300.00, which the folder alone shows. The declined payment is authentic evidence of a payment that did not go through ("Worth knowing"). With `--no-link-payments` there are no findings across bundles, Q11 is "Cannot tell" for every bundle, 01 to 04 are VERIFIED, and the statement says that the files were read one by one and the payments were not compared.

The sample is made with fresh keys every time, so its tokens differ from run to run; everything shown above does not (a test keeps this page in step with the command).

## What it cannot tell

These points are printed in section 6 of every assessment, followed by the limits of the verifier itself (the "Limits" section of every verification report).

- **This is a sample.** The assessment describes the evidence of the payments in the folders given, usually sandbox or test payments. It does not show what your production system will store, and the counts are not rates: they do not predict how often evidence will fail in production or how often payments will be disputed.
- **Keys are not bound to legal identities.** The tool checks signatures against the keys it is given. Unless you pinned keys that you obtained from each party yourself, it cannot tell whose keys signed the evidence, and pinned keys are only as reliable as the way you got them.
- **Keys and records change.** The signatures were checked with the keys given for this run. The assessment cannot tell whether the same keys, and the stored documents, will still be available when a dispute arrives 30 to 120 days after the purchase.
- **Linking sees only this folder.** The bundles were read together, so a payment mandate or checkout used for two payments within the folder is found, but payments that are not in the folder are not seen: a budget or use limit can be shown exceeded by the payments in the folder, never shown respected, and a mandate with such a limit stays not verified. With `--no-link-payments` this item reads instead: "One bundle is one payment. The bundles were verified one by one: whether the same mandate was used for several payments, and whether a budget or a use limit was kept across payments, was not checked."
- **The tool checks the evidence, not the decision.** It does not tell whether a card network, a payment processor, an arbitrator or a court would accept this evidence, and it does not decide a dispute. It is not legal advice.
- **Nothing after the receipts** is covered: delivery, refunds and chargebacks are outside AP2 evidence, and so is anything outside AP2 such as card-network messages.
- **What was not stored cannot be seen.** A withheld part of a mandate, a receipt that was never kept, or a payment history that was not recorded cannot be reconstructed by this tool, and the assessment cannot tell whether it still exists elsewhere.

`INCOMPLETE` is not a mild `FAILED` and not a pass (see the README's limits): in an assessment it always counts as a payment that could not be defended.
