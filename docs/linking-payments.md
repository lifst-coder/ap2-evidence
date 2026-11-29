# Linking payments across bundles

One bundle is one payment. Verified alone, it cannot show that its payment mandate was used a
second time, that its checkout was paid twice, or what was spent earlier under the same open
mandate. `verify FOLDER --link-payments` reads all bundles of one batch run together and adds
four checks across bundles (`LK01`-`LK04`) to each report.

```bash
ap2-evidence verify evidence-folder --link-payments --trusted-keys keys.json --require-pinned --out-dir reports
```

Linking is off by default for `verify`. (`ap2-evidence assess FOLDER` reads the bundles
together by default, because an assessment of one system's stored evidence is exactly the case
where the bundles belong together; see
[readiness-assessment.md](https://github.com/lifst-coder/ap2-evidence/blob/main/docs/readiness-assessment.md).
A signed record of `record make` is always about one bundle verified alone.) Without linking,
every report file of a batch run (written with `--out-dir`, LF line endings on every system) is
byte for byte the report file that bundle gets when verified alone with `--out` (only the time
in `generated_at` differs); text redirected from stdout has the platform's line endings. When bundles of the run share an open payment
mandate the summary ends with one line:

```text
4 bundles share an open mandate; add --link-payments to check reuse and cumulative limits across them
```

`--link-payments` works on any batch run (a folder, several files, `--recursive`). It is
refused for a single bundle. What it can show is limited to the files of the run: a payment
that is not in the folder does not exist for it.

## Try it on the sample folder

`ap2-evidence demo --sample-folder sample` writes twelve bundles signed with one set of
throwaway keys to `sample/evidence` and the keys to `sample/trusted-keys.json` (the files and
what each shows are listed in
[readiness-assessment.md](https://github.com/lifst-coder/ap2-evidence/blob/main/docs/readiness-assessment.md#sample)):

```bash
ap2-evidence demo --sample-folder sample
```

```bash
ap2-evidence verify sample/evidence --link-payments --trusted-keys sample/trusted-keys.json
```

```text
VERDICT     OUTCOME      KEYS    FAIL  SKIP  FILE  [CHECKS]
FAILED      -            pinned     1    13  sample/evidence/01_payment.json  [failed: LK03]
FAILED      -            pinned     1    13  sample/evidence/02_payment_copy.json  [failed: LK03]
FAILED      -            pinned     1    13  sample/evidence/03_payment_presented_again.json  [failed: LK03]
FAILED      -            pinned     1    13  sample/evidence/04_second_payment_same_checkout.json  [failed: LK03]
VERIFIED    success      pinned     0    13  sample/evidence/05_payment.json
FAILED      -            pinned     1    13  sample/evidence/06_over_limit.json  [failed: PM32]
INCOMPLETE  -            pinned     0    21  sample/evidence/07_missing_receipt.json  [not verified: B02, PR01, PR02, PR03, PR04 (+2)]
FAILED      -            pinned     4    13  sample/evidence/08_tampered.json  [failed: CM04, CM09, CM34, PM31]
VERIFIED    declined     pinned     0    13  sample/evidence/09_declined.json
INCOMPLETE  -            pinned     0    11  sample/evidence/10_budget_payment_1.json  [not verified: PM39]
INCOMPLETE  -            pinned     0    11  sample/evidence/11_budget_payment_2.json  [not verified: PM39]
FAILED      -            pinned     1    11  sample/evidence/12_budget_payment_3.json  [failed: LK04]

12 bundle(s): 2 VERIFIED, 7 FAILED, 3 INCOMPLETE, 0 unreadable. Worst: FAILED (exit code 1)
1 VERIFIED bundle(s) with outcome declined: payment declined (per the payment receipt); the evidence is sound, but the payment did not go through
linked payments (--link-payments): 2 open mandate(s) shared by 12 bundle(s); 4 finding(s) across bundles
  12 bundle file(s) hold 10 distinct payment(s): copies and other files of one payment are counted once, and the verdict counts above are per file
  identical files, counted as one payment: sample/evidence/01_payment.json, sample/evidence/02_payment_copy.json
  LK01 WARN duplicate_file: sample/evidence/01_payment.json, sample/evidence/02_payment_copy.json, sample/evidence/03_payment_presented_again.json
  LK01 WARN same_payment_partial: sample/evidence/01_payment.json, sample/evidence/02_payment_copy.json, sample/evidence/03_payment_presented_again.json
  LK03 FAIL checkout_paid_twice: sample/evidence/01_payment.json, sample/evidence/04_second_payment_same_checkout.json
  LK04 FAIL budget_exceeded: sample/evidence/12_budget_payment_3.json
  3 bundle(s) had a budget or use limit checked against the earlier payments in the run (LK04): that can show a limit exceeded, never that it was respected, because payments not in the run are not counted
```

(On Windows the file names are printed with `\`.) 01, 02 and 03 are one payment: 02 is a byte
copy, 03 the same checkout and amount approved again with a receipt for the same payment id.
04 is a second payment for that checkout with its own payment id, so the four files are
FAILED by LK03; the LK03 detail of 01 says "Same payment as this bundle: ...02_payment_copy.json,
...03_payment_presented_again.json" and "A different payment for the same checkout:
...04_second_payment_same_checkout.json". Taken alone, each of them is VERIFIED. 12 is the payment
that takes the budget mandate over USD 300.00; 10 and 11 stay INCOMPLETE, because a folder can
show a budget exceeded but never kept.

## What is compared

### Identity: what was signed, never the signature

A signed token is identified by its **signed contents**: the SHA-256 (base64url) of its payload
written as canonical JSON (`json.dumps(payload, sort_keys=True, separators=(",", ":"),
ensure_ascii=True)`). The signature is not part of it, and neither is the protected header.

The signature is left out because ECDSA signatures are malleable: from a valid signature
`(r, s)` anyone can compute `(r, n - s)`, which verifies too, without any key; about half of
honest P-256 signatures have the high `s`, so a rule "low `s` only" would refuse honest
evidence. A signer who signs the same payload twice also gets a new signature each time. An
identity that included the signature (as the SHA-256 of the whole compact JWS does) could
therefore be changed by anyone holding a copy, and a copy with the other signature would look
like a second payment. The header is left out because it holds no claim about the payment
(`alg`, `typ`, `kid`), while the signer could vary it (member order, another `kid`, extra
members) to make a second value; whose key signed is decided by the signature checks, not by
the identity. Base64url re-encoding cannot make a second value either: this tool accepts only
the canonical encoding of each byte string.

So an identity does not depend on the signature, the JWS header, the JSON serialisation of the
payload, or the disclosures presented with an SD-JWT (withheld or added). It changes when any
signed claim changes, and only the signer's key can do that. It does not say whose key signed:
a token signed by another key with the same contents has the same identity, and is told apart
by the signature checks of its own bundle (a bundle whose signatures did not verify takes no
part in LK02-LK04).

This identity is used only across bundles. The single-bundle checks keep the forms AP2
defines: a receipt's `reference` is still compared with the SHA-256 of the whole closed
mandate JWT or of the presented segment (PR04, SDK and prose forms), and `transaction_id` with
the SHA-256 of the whole checkout JWT (PM30). Single-bundle verdicts do not depend on anything
on this page.

| Identity | Computed from | Who can make a second value for "the same thing", and with which key | Can a second value hide a violation or frame someone? |
| --- | --- | --- | --- |
| Open payment mandate | Signed contents of segment 1 of the payment mandate chain (issuer-signed). | Nobody without the issuer's key: another signature, header or serialisation gives the same value. The issuer can issue a second mandate with other contents. | The agent would gain from splitting the group (each group is checked against the budget on its own); it cannot, because it does not sign this payload. A second mandate issued by the issuer is a second authorisation with its own limits (see "Limits under collusion"). A second value cannot frame: a payment in the group counts only with the agent's closed mandate and the processor's receipt. |
| Closed payment mandate | Signed contents of the last segment (agent-signed). | The agent, with its key: other contents (another `iat`, `nonce`, amount). Nobody else. | Splitting the LK02 group gains the agent nothing: a second closed mandate for the same checkout is in the same LK03 group, which the agent cannot split, and each is a payment in LK04 only with its own processor receipt. A second value cannot frame: two closed mandates are two payments only with two receipts that the processor signed. |
| Checkout | Three values, any of which joins two payments into one checkout group, also through a third payment: the closed mandate's `transaction_id` (SHA-256 of the whole checkout JWT); the signed contents of the checkout JWT, when it is disclosed and bound (PM30 PASS); and the checkout `id` together with the thumbprint of the merchant key that verified the checkout JWT (CM32 PASS). | Anyone can make a second `transaction_id` (another signature), but not a second value of the other two. The merchant, with its key, can issue a checkout with another `id`. | The agent would gain from splitting (pay one checkout twice); it cannot while the checkout JWT is disclosed, because the merchant signed its contents and its `id`. Withholding the checkout JWT leaves only `transaction_id`, but that bundle is then FAILED on its own (CM30) or INCOMPLETE (no checkout mandate). The `id` is used together with the merchant key, so a merchant that updates a checkout keeps it one checkout. A second value cannot frame: LK03 FAILs only with two processor receipts for different payments. |
| Payment receipt | Signed contents of the payment receipt (processor-signed). | Nobody without the processor's key. The processor can re-issue a receipt with other contents (another `iat`, other confirmation ids). | A re-issued receipt with the same contents is the same receipt. One with other contents is a second payment only if it carries another payment id (next row). |
| Payment | For a receipt that counts and reports success: its `iss` and `payment_id`. For such a receipt without a `payment_id` (prose form): its closed mandate, so these receipts show at most one payment per closed mandate. Files are grouped into payments by the rule of *One payment* below. | Only the processor, with its key. | A processor that gives one payment id to two payments hides the second (collusion); when the two are for different checkouts or amounts the folder shows the contradiction (`payment_id_reused`). Two payment ids for one closed mandate, or two payments for one checkout, can only be shown by receipts the processor signed; nobody else can make them. |

The checkout `id` was added to the signed contents because of the merchant's own updates: a
checkout session keeps its `id` when its contents change, so paying an earlier and a later
version of the same session is paying one checkout twice. The signed contents alone would not
show that; the `id` alone, without the merchant key, would let any merchant key join checkouts
of another merchant.

### One payment

Every count across bundles uses one grouping of the files into payments: LK01 (which files are
the same payment), LK02 and LK03 (how many payments), LK04 (the earlier payments), the line
"N bundle file(s) hold M distinct payment(s)" of the batch summary and the counts of
`ap2-evidence assess`. Each linked report names its group in `linked.payment_group`. Every file
belongs to exactly one payment; a payment may also be one that was declined or shows no receipt.

Files are one payment when they are:

- the same file bytes, or the same four artifacts by signed contents (copies, LK01);
- the same closed payment mandate with the same payment receipt, with receipts for the same
  payment id that do not report different outcomes, with a receipt without a payment id next to
  the one payment its closed mandate shows (a receipt without a payment id cannot be told apart
  from the same receipt issued again, so it never shows a second payment), or without a receipt
  when the closed mandate shows at most one payment;
- receipts for the same payment id from the same `iss` under two closed mandates for the **same
  checkout and the same amount**: a retry of one payment (the agent approved the checkout again,
  the processor charged once);
- receipts without a payment id for a checkout that at most one other payment paid: the receipts
  do not show two payments (LK03 warns).

A retry and a reuse of a payment id are told apart by what was signed: the same checkout (by
the identity table above) and the same amount is a retry; one payment id for a **different
checkout or a different amount** is a contradiction of the processor's own receipts. It is
counted as one payment, the lower bound, and never passes silently: LK01 warns
`payment_id_reused` on each file, and LK04 is a WARN `count_uncertain` instead of a PASS for
every payment whose history involves it (with what the limit gives when they are counted
separately). The same WARN is given when receipts without a payment id were joined for one
checkout. A receipt without a payment id next to two payments of its closed mandate or of its
checkout could belong to either; it is counted with neither (LK04 names it as not counted).

A count that rests on such a lower-bound grouping is never stated as a fact. The batch summary
prints it as a range with the reason ("2 bundle file(s) hold 1 or 2 distinct payment(s):
receipts without a payment id cannot tell whether a checkout was paid once or more than once"),
the JSON summary has `linking.payments` (the lower bound), `linking.payments_max` and
`linking.uncertain`, each report `linked.count_uncertain` and `linked.payment_group_certain`,
and the LK01 and LK03 details say "not shown to be one payment". Such a warning changes no
verdict, so `verify` can exit 0: exit 0 with an uncertain count means "not shown to be paid
twice", not "shown to be paid once". In `assess` every warning that rests on such a grouping
(`checkout_payment_repeated` with receipts without a payment id, `payment_id_reused`,
`receipt_outcome_differs`, `count_uncertain`) is in "Should fix" and single use is "Cannot
tell", so the statement is at best "Ready with gaps". Copies and the same payment presented
again with the same payment id are certain and stay "Worth knowing".

A `payment_id` that is an empty string is treated as no payment id (the receipt counts as one in
the prose form for linking); PR03 does not reject it.

A declined receipt is not a payment. A declined receipt and a successful one with the same
payment id are never one payment and never copies: both files get LK01 `receipt_outcome_differs`
("two receipts with one payment id report different outcomes") and the relation `same payment
id, other outcome`; only the payment processor can say which is final.

A bundle whose identity cannot be computed (for example a token whose signed contents cannot be
written as canonical JSON) is compared with identical files only. It gets LK01
`identity_unreadable` and LK02-LK04 SKIP `identity_unreadable`, every other bundle's LK02 and
LK03 PASS names it ("Not compared ..."), `linked.not_compared` lists it, and `assess` answers
"Cannot tell" for single use. Since numbers that no float can hold (`1e400`) are refused when a
token is read, an authentic bundle does not reach this in practice; it is the second line of
defence.

### Which payments count

Some facts are used only when the bundle's own checks show them to be authentic. A bundle is
**authentic** for linking when its open mandate's issuer signature verified (PM03 PASS) and its
closed payment mandate is signed by the agent key the open mandate binds, is bound to the open
mandate and has readable fields (PM08, PM09 and PM13 PASS, or not applicable for a one-segment
mandate). A payment receipt **counts** when its signature, fields, reference and time checks
passed (PR02, PR03, PR04, PR06), the same rule that decides the outcome of a single report.

## The checks

| ID | Check | FAIL | WARN |
| --- | --- | --- | --- |
| `LK01` | Same payment in other files | never | the payment's evidence is in another file; one payment id given to a different checkout or amount (`payment_id_reused`); one payment id with another outcome (`receipt_outcome_differs`); the bundle could not be identified (`identity_unreadable`) |
| `LK02` | Closed payment mandate used for one payment only | two counting receipts reporting success with different payment ids (`iss` and `payment_id`) for one closed mandate | the closed mandate appears with another receipt that does not show a second completed payment |
| `LK03` | Checkout paid only once | two different authentic closed payment mandates for the same checkout, with counting receipts that report success for two different payments (two different payment ids; a receipt without a payment id can only warn); only for the bundles that hold one of these payments | a second authorisation for the checkout without a second payment (`checkout_payment_repeated`), or a bundle whose own authorisation shows no payment for a checkout that others paid twice (`checkout_paid_twice_elsewhere`) |
| `LK04` | Cumulative budget / recurrence with the payments in this folder | the earlier payments in the folder plus this one exceed `payment.budget` or `max_occurrences` | instead of a PASS, when the receipts do not say how many payments some files involved show (`count_uncertain`, see *One payment*) |

`ap2-evidence explain LK02` shows one in full; `docs/checks.md` lists them with their reason
codes.

### Copies are not a second payment (LK01)

Three kinds of copies count as one payment:

- the same file bytes in two files (`duplicate_file`; the batch summary also lists them as
  identical files);
- the same four artifacts (checkout mandate, payment mandate and both receipts, compared by
  their signed contents, so a token with another signature or header is the same artifact)
  with other bundle members, for example another `note` or other keys (`duplicate_evidence`);
- the same closed payment mandate with the same payment receipt, a receipt for the same
  payment id, or without a payment receipt in one of the files, when the files with that
  closed mandate show at most one payment (`same_payment_partial`; a file without a receipt
  next to two payments could belong to either, so it is a copy of neither);
- a retry: another closed payment mandate for the same checkout and amount, with a receipt for
  the same payment id, or with a receipt without a payment id where the receipts do not show two
  payments (`same_payment_partial` too; see *One payment*).

LK01 also warns, with its own reason, when receipts for one payment id contradict each other
(`payment_id_reused`: another checkout or amount; `receipt_outcome_differs`: another outcome),
and when the bundle could not be identified (`identity_unreadable`).

A copy is never a second payment: a byte copy, a copy with another signature on any token
(the other ECDSA signature, or the same payload signed again), and a copy whose receipt was
re-issued with the same payment id all show the same payment, so they never make LK02, LK03
or LK04 count a second payment (a receipt re-issued with other contents is still named in an
LK02 warning). LK01 is a warning and never changes a verdict.

### The same closed mandate for two payments (LK02)

"The mandate was used for two payments" is shown only by the payment processor: two receipts
that count, report success and carry different payment ids (`payment_id` under the same or
another `iss`) for the same closed mandate. Then every bundle holding that closed mandate is
FAILED. Two receipts for one closed mandate that do not meet this are a warning: one of them
declined (a retry after a decline looks the same), one that does not count, the same payment
id issued again with other contents, or receipts without a `payment_id` (the prose form). A
receipt without a payment id cannot be told apart from a receipt the processor issued again
for the same payment, so it never shows a second payment. A closed mandate found with the same
receipt, or once with and once without a receipt, is the same payment (LK01).

### The same checkout under two authorisations (LK03)

Two different closed payment mandates for the same checkout (see the identity table: the same
merchant-signed checkout contents, the same checkout `id` under the same merchant key, or the
same `transaction_id`) are two authorisations to pay one checkout. If counting receipts that
report success show two different payments for them, the checkout was paid twice, and each
bundle that holds one of these payments, or a copy of it, is FAILED. A bundle whose own
authorisation has no such receipt in the run is not called paid: it gets a warning
(`checkout_paid_twice_elsewhere`) that names the files with the payments. Receipts with one
payment id for two authorisations are one payment (a processor that deduplicates two
authorisations of one checkout does that), and are a warning. A receipt without a payment id
never shows a second payment: two different closed mandates for one checkout, one with a
receipt in the prose form and one with a `payment_id` (or both in the prose form), are a
warning (`checkout_payment_repeated`), never a FAIL; only receipts with different payment ids
FAIL. Only authentic closed mandates
take part: a closed mandate signed by another key than the one the user bound (PM08 FAIL)
shows no payment.

Each LK03 detail says, for its bundle, which files are the same payment ("Same payment as this
bundle: ...") and which are a different payment for the same checkout ("A different payment for
the same checkout: ..."), with the files of one payment joined by `=`.

A bundle that is FAILED only because of other files says so in its first lines: the finding
names the check across bundles and the files that hold the other payments, then what the
bundle is when taken alone. In the batch summary, a finding of LK02 or LK03 lists one file per
payment; copies of a payment are listed under LK01, never as a further payment.

LK02 and LK03 do not require the other bundle to be free of other failures: a payment above the
user's limit (PM32 FAIL) is still a payment. They require the signatures above.

### Budget and use limits with the folder as history (LK04)

For a bundle whose PM39 is a required SKIP because it needs history, the bundle is verified
again with `history=`, exactly as `--prior-total` and `--prior-uses` do, and the PM39 result of
that run becomes LK04. The history is made from the other bundles of the run under the same
open payment mandate:

- **Which payments count.** A payment counts as spent when it is authentic and its payment
  receipt counts and reports success, whatever else its bundle fails. A declined payment
  spends nothing. A payment without a counting receipt is not counted, because nothing shows
  that money moved. A payment whose bundle is FAILED for another reason (for example above the
  user's per-payment limit, PM32, or not matching the checkout total, XC01) still counts: the
  processor's signed receipt shows the money moved, and if such payments were left out,
  whoever assembles the folder could take an earlier payment out of the history by breaking
  an unrelated part of its bundle (a wrong `expected` value, a swapped checkout receipt). Its
  signatures are what decide; a payment whose mandate or receipt signature did not verify is
  not counted, and the LK04 detail names every payment of the group that was not counted and
  why. Payments are counted by the grouping of *One payment*: copies count once, one payment
  id from one processor counts once (also when it is given for two closed mandates; for a
  different checkout or amount LK04 is then a WARN `count_uncertain`), a receipt without a
  payment id counts with the payment of its closed mandate, receipts without a payment id
  count once per closed mandate (and once per checkout that no other payment paid), and two
  payment ids on one closed mandate (LK02) count twice. Of the files of one payment, the
  smallest amount is the one counted. `prior_uses` is the number of counted payments;
  `prior_total` their sum in the
  currency of this payment (payments in another currency are named and left out).
- **Which are earlier.** Payments are ordered by the payment processor's receipt `iat`, which
  the agent cannot choose; a payment whose receipt has no `iat` (the prose receipt form) is
  placed by the agent's closed mandate `iat`. Equal times are broken by the closed mandate
  `iat`. Payments still equal, and payments with no usable time, are treated as simultaneous:
  each is in the other's history. A bundle without a counting receipt leaves out every bundle
  with its own closed mandate (that may be its own payment, stored with the receipt).
- **What a result means.** The folder history is a lower bound: payments under the same
  mandate that are not in the folder are not counted. A FAIL is therefore shown: the payments
  in the folder alone already exceed the limit, and more payments can only add to it. A PASS is
  not: LK04 says so in its detail, and PM39 stays a required SKIP, so the bundle stays
  INCOMPLETE. Within a budget is never reported as proven. To have it checked, pass the
  complete earlier spend with `--prior-total` and `--prior-uses` for that one bundle.

## Effect on verdicts and exit codes

The three verdicts keep their meaning. FAILED means something is shown to be wrong; INCOMPLETE
means something required could not be checked.

- A FAIL of LK02, LK03 or LK04 makes the bundle FAILED. Its report then says, in the finding,
  what the bundles show together and what the bundle is when taken alone.
- LK01-LK04 are never required. A SKIP or WARN changes no verdict; a WARN is repeated in a note
  at the start of the conclusion.
- The batch exit code is computed from the verdicts after linking, as before: 2 if a file is
  unreadable, else 1 if any bundle is FAILED, else 3 if any is INCOMPLETE, else 0.

## Where the results are

- Each report has a separate section, "Across bundles (read together with --link-payments)",
  directly after the verdict: the verdict taken alone, the other files involved and why, and
  the four checks. In `--format json` it is the `linked` member
  (`schemas/report.schema.json`): `verdict_alone`, `open_mandate` and `closed_mandate` (the
  identities of the table above, not receipt references), `payment` and `payment_group` (the
  payment of *One payment*: reports with the same `payment_group` are one payment),
  `not_compared`, `related`, `related_omitted` and `checks`. The `checks`, `summary` and `broken_links`
  members are unchanged and hold the single-bundle checks only; `verdict` includes LK checks.
- The text summary marks failed LK checks in the row (`failed: LK02`) and lists after the
  counts the shared open mandates, how many distinct payments the files hold ("4 bundle file(s)
  hold 2 distinct payment(s)": the verdict counts are per file), the files that could not be
  identified, identical files and every FAIL or WARN with its files.
- The JSON summary has a `linking` member (with `files`, `payments` and `unidentified`) and
  each row a `link` member with its `payment_group` (`schemas/batch-summary.schema.json`). With `--link-payments`, `failing_checks` also lists
  failed LK checks.
- The CSV summary gets four more columns: `verdict_alone`, `open_mandate`, `link_checks`
  (`LK02:FAIL:closed_mandate_reused ...`) and `related_files` (separated by `; `).

## Attacks on linking, and what is left open

Whoever assembles the folder decides which files are in it. For each way to change the result:

- **Removing files.** A payment that is not in the folder is not seen: removing the earlier
  payment makes a budget violation disappear, removing the second presentation makes a reuse
  disappear. This cannot be closed from inside the folder. It is why a pass of LK04 is not a
  pass of PM39. Get the payments from the payment processor's records, not from the party
  whose agent is being checked. Breaking an earlier payment's signatures, or withholding
  disclosures of its open mandate so that its closed mandate no longer binds to it (PM09), has
  the same effect as removing it; the LK04 detail names it as not counted, with the reason.
  Breaking any other part of its bundle does not take it out (see "Which payments count").
- **Adding copies.** Copies are counted once (LK01) and are never a second payment, also when
  a token in the copy carries another valid signature: identities are the signed contents
  (see "Identity"), so the other ECDSA signature `(r, n - s)`, which anyone can compute, and a
  payload signed again by its signer give the same payment. A payment counts if any copy of
  it counts, so adding a broken copy of an earlier payment does not take it out of the
  history.
- **Splitting a group with another signature.** Presenting the issuer's open mandate with
  the other ECDSA signature in some payments, or paying the merchant's checkout once more
  under its other signature or a new signature over the same payload, does not split the open
  mandate group (LK04) or the checkout group (LK03): both are identified by contents the agent
  cannot sign.
- **Reordering files.** The result does not depend on file names or the order of files; only
  signed times order payments (tested by shuffling).
- **Back-dating.** The closed mandate's `iat` is signed by the agent, the party being checked;
  the receipt's `iat` by the payment processor. Order uses the processor's time first, so an
  agent cannot move a processed payment earlier. Moving times only changes which bundle shows a
  budget violation, never whether one shows: in any order the last payment has all others as
  history, and simultaneous payments have each other. A processor that back-dates its own
  receipts can only do the same. What the signed times cannot tell is which of two payments
  made in the same second came first; both then FAIL (`same-second-payments` in
  docs/cross-implementation.md).
- **A forged earlier bundle.** A forged payment can only add to the history, which makes an
  honest later payment FAIL: it frames, it does not hide. To count, it must carry the real
  open mandate (signed by the issuer), a closed mandate signed by the agent key that mandate
  binds, and a processor receipt. Without pinned keys, the processor key can come from inside
  the forged bundle. LK01, LK02, LK03 and LK04 say so when they rest on such keys, also in
  their warnings. This matters in the other direction too: a receipt signed with a key carried
  in a bundle that claims the payment id of an existing payment turns a second payment into
  "the same payment" (a warning instead of a FAIL). The warning then says that the receipts
  were checked only with keys from inside the bundles, `assess` answers "Cannot tell" for single
  use and puts the warning in "Should fix", so its statement cannot be "No defects found" on
  that basis. Run with
  `--trusted-keys` and `--require-pinned`: then a signature checked only with a bundle key is
  a SKIP, so a mandate or receipt signed with a key from inside a bundle does not count, and a
  payment forged that way is not used. Pinning does not stop copies of real, correctly signed
  tokens; that is what the identity rule above is for.
- **Withholding receipts.** A payment without a counting receipt is not history, and a second
  presentation without a receipt is not reuse. Withholding the receipt therefore weakens what
  linking can show; it never turns a FAILED into VERIFIED, and the bundle without a receipt is
  INCOMPLETE on its own.
- **Several open mandates.** Limits are per open payment mandate. Payments split over several
  open mandates are not added up: each mandate has its own budget, as in AP2.

### Who an accusation rests on

Each FAIL across bundles rests only on signatures of parties other than the one that would
gain from it. LK02 and LK03 FAIL say that the agent's authorisation was used for two payments,
or a checkout was paid twice; they need two receipts that count and that the payment processor
signed with different payment ids. LK04 FAIL says that the agent went over the user's limit;
it needs the issuer's open mandate, closed mandates the agent signed with the key that mandate
binds, and the processor's receipts. Nobody can make these without the key of the party that
signed them, so a copy, a second signature or another header can make no FAIL. Without
`--require-pinned` the processor's and the issuer's keys may come from inside a bundle; the
detail of the check says so.

### Limits under collusion

The identity rule keeps a single party from splitting what it does not sign. Two parties
acting together, or one party making a new signed statement, can still do the following, and
nothing in the folder shows it:

- **Issuer and agent.** The issuer can issue a second open payment mandate (other `iat`,
  `jti` or limits). Payments under it are another group with its own budget.
- **Merchant and agent.** The merchant can issue a second checkout for the same goods with
  another `id`. Paying both is two checkouts for LK03. A merchant that reuses one checkout `id`
  for two different orders under one key makes them one checkout, so paying both is a FAIL of
  LK03 that rests on the merchant's own signature.
- **Processor and agent.** The processor can give two payments one payment id, or issue
  receipts without a `payment_id`: then the receipts show one payment, and LK02 and LK03 can
  warn at most. A processor that signs a receipt it should not sign (a second success with a
  new payment id) is stating, under its own key, that it charged twice.
- **The agent alone.** The agent can sign another closed mandate for the same checkout (another
  `iat`). That is a second authorisation in the same LK03 group; it is a second payment only
  with a second processor receipt.

- **The processor's name is the receipt's own claim.** A payment is identified by the receipt's
  `iss` string and its `payment_id`, not by the key that verified the receipt. Two processors
  that write the same `iss` and give the same payment id make one payment; one processor that
  writes two different `iss` values makes two. The receipt's signature decides whether it
  counts at all (PR02); which key that was is in the report, not in the identity.

Not covered: payments in other runs, revocation of a mandate, refunds and chargebacks (a
refunded payment still counts as spent), a declined payment that was in fact charged, and the
checkout side (a closed checkout mandate used for two orders without a second payment).

## Speed

Linking adds one more verification for each bundle that has a budget or use limit and needs
history, and longer reports when many files are related. Measured on one Windows 11 machine
with 16 logical CPUs and Python 3.12, wall-clock time of the whole command, best of three,
with process start (0.4 s) included:

| Folder | Run | `--jobs 1` | `--jobs 4` | `--jobs 8` |
| --- | --- | ---: | ---: | ---: |
| 300 unrelated demo payments | summary only | 1.8 s | 2.1 s | 2.4 s |
| 300 unrelated demo payments | `--out-dir` text reports | 4.7 s | 3.4 s | 3.4 s |
| 300 unrelated demo payments | `--link-payments --out-dir` | 5.0 s | 3.6 s | 3.5 s |
| 30 open mandates with a budget, 10 payments each | `--link-payments --out-dir` | 6.4 s | 4.8 s | 4.7 s |
| 1000 files, 5 payments copied 200 times each | `--out-dir` text reports | 14.8 s | 9.0 s | 8.2 s |
| 1000 files, 5 payments copied 200 times each | `--link-payments --out-dir` | 30.3 s | 15.0 s | 12.8 s |

Verifying one bundle takes about 5 ms and writing its text report about 10 ms more.
`--jobs N` verifies and renders in N processes and gives the same output in the same order.
Starting the worker processes costs more than it saves when only the summary is printed; with
`--out-dir` it saves about a third from a few hundred bundles on. Linking itself (and the
second verification for LK04) runs in the main process.
