# Verification records

A report file is text anyone could have typed. A **verification record** is a signed statement of what `ap2-evidence` found: which bytes it verified, with which pinned keys, with which options, with which tool version, and what the result was. Together with an **archive** that holds the bundle, the keys and the reports, it lets you or someone else run the same verification again months later, after keys have rotated and nobody remembers which keys were trusted on the day.

Two uses:

1. **Keeping evidence for later.** A dispute arrives 30 to 120 days after the purchase. Make a record and an archive when the evidence is captured, and keep the archive.
2. **Showing a result to someone else.** Instead of "we verified it ourselves", hand over a record that names the exact bytes, keys and tool version, signed by an identifiable key. The other side can check the signature and re-run the verification themselves. A third party with no stake in the dispute can issue the record instead.

What a record does not do is under [Limits](#limits). Read it before relying on a record.

## Commands

```text
ap2-evidence record new-key --out KEY.pem [--public-out PUB.jwk]
ap2-evidence record make BUNDLE [verification options] --signing-key KEY.pem --out FILE [--archive FILE.zip] [--force]
ap2-evidence record check [RECORD] [--bundle FILE] [--trusted-keys FILE] [--archive FILE.zip] [--signer-key PUB] [--defaults]
```

### `record new-key`

Writes a new EC P-256 private key in PEM (PKCS#8, not encrypted) and, with `--public-out`, the public key as a JWK whose `kid` is its RFC 7638 thumbprint. It never replaces an existing file. On Linux and macOS the private key file is created with permissions `0600` (owner only); on Windows it gets the permissions of its folder, so keep it in a folder only you can read. There is no passphrase prompt: the tool never prompts for anything.

Give the public key (or just its thumbprint) to whoever will check your records, by a channel they trust: your website, a signed e-mail, a contract annex.

**A key made elsewhere.** `--signing-key` accepts any unencrypted EC P-256 private key in PEM, PKCS#8 (`-----BEGIN PRIVATE KEY-----`) or SEC1 (`-----BEGIN EC PRIVATE KEY-----`). With OpenSSL:

```text
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signer.pem
openssl pkey -in signer.pem -pubout -out signer.pub.pem
```

`signer.pub.pem` is accepted by `record check --signer-key`. A passphrase-protected key is refused, because the tool cannot ask for the passphrase; write an unencrypted copy for the signing run (`openssl pkey -in protected.pem -out plain.pem`), keep it private and delete it afterwards. Keys held in a hardware module or a cloud key service cannot be used directly in this version.

### `record make`

```text
ap2-evidence record make purchase.bundle.json --trusted-keys keys.json --signing-key signer.pem --out purchase.record.jws --archive purchase.archive.zip
```

It takes one bundle file (or `-` for stdin) and the same verification options as `verify`: `--trusted-keys`, `--issuer-key`, `--merchant-key`, `--processor-key`, `--expect-checkout-aud`, `--expect-checkout-nonce`, `--expect-payment-aud`, `--expect-payment-nonce`, `--skew`, `--at`, `--require-pinned`, `--expect-agent-key`, `--expect-checkout-id`, `--expect-merchant-id`, `--expect-total`, `--require-constraint`, `--prior-total` and `--prior-uses`. It reads and verifies the bundle exactly as `verify` does (the same function, `verify_bundle`), then signs the statement described below. Loose token files and batch runs are not supported: pack them into a bundle first with `ap2-evidence pack`.

**One bundle, verified alone.** A record is about one bundle verified on its own, as `ap2-evidence verify BUNDLE` verifies it. `record make` has no `--link-payments` option, and a record never holds a result across bundles (the checks LK01-LK04 of [linking-payments.md](https://github.com/lifst-coder/ap2-evidence/blob/main/docs/linking-payments.md)): its `result.checks` are the 86 checks of the bundle. So a record cannot show that the mandate was not also used for another payment. To check that, verify the bundles of a run together (`verify FOLDER --link-payments`, or `assess FOLDER`), and keep that summary next to the records. Figures given with `--prior-total` and `--prior-uses` are recorded in `options.history`, as what the person running the tool asserted.

**The options are the signer's.** Every option changes what the verification finds, and a record reproduces with the options it records, whoever chose them. A time tolerance of days hides receipts signed before their mandate, an `--at` in the past checks validity on another day, `--prior-total 0 USD --prior-uses 0` turns a budget that needs history into a pass, and an expectation chosen to match makes `EX` checks pass. So `record make` prints an **Options** block that lists every option in plain words and marks with `*` each one that differs from what `verify` uses by default, and `record check` prints the same block and repeats the differing options on its RESULT line. As in `verify`, a `--skew` above 86400 seconds (one day; the default is 300) is refused.

- If the bundle cannot be read (missing file, not JSON, not a bundle), or an option is refused, nothing is signed and the exit code is 2.
- For `VERIFIED` (exit 0), `FAILED` (exit 1) and `INCOMPLETE` (exit 3) a record is written and the exit code is the verdict's, as with `verify`. A signed "this evidence is defective" is as useful as a signed pass.
- When no key was pinned, `record make` says so in words: every signature was then checked only with keys carried in the bundle.
- When the signing key is also one of the evidence keys (a key pinned for a role, the agent key the mandates name, or a key carried in the bundle), `record make` and `record check` print a note: a record signed by a party to the payment is that party's statement about its own evidence.
- `--out` and `--archive` are not replaced if they exist, unless `--force` is given. Neither may name one of the input files.

### `record check`

```text
ap2-evidence record check --archive purchase.archive.zip --signer-key signer.jwk
ap2-evidence record check purchase.record.jws --bundle purchase.bundle.json --trusted-keys keys.json --signer-key signer.jwk
```

In this order it:

1. Verifies the record's ES256 signature with the public key carried in the record's header. Any other `alg` (including `none` and HMAC algorithms such as `HS256`), any header member other than `alg`, `typ`, `kid` and `jwk`, a `jwk` with any member other than `crv`, `kty`, `x` and `y`, a `kid` that is not the thumbprint of `jwk`, or a statement whose `signer.thumbprint` names another key is a signature failure.
2. Says who signed, only as a key thumbprint. With `--signer-key` it compares the key in the record with the key you supplied: "the signer key matches the one you supplied", or "valid signature by a different key than the one you supplied" (exit 4). Without `--signer-key` it says the record was "signed by the key carried in the record; this shows the record was not altered after signing, not who signed it". Anyone can make a valid record with their own key; only a key you obtained from the signer yourself tells you who signed.
3. Checks that the payload is the canonical JSON of the statement, that the statement has the shape of [`schemas/record.schema.json`](https://github.com/lifst-coder/ap2-evidence/blob/main/src/ap2_evidence/schemas/record.schema.json), and that it agrees with itself: the counts are the counts of the listed checks, the exit code is the verdict's, the verdict is `FAILED` exactly when a check failed, and the key trust says "pinned" only if keys are listed. A statement that does not is refused (exit 2). What the record says is then shown as "the signer's statement" (verdict, outcome and key trust, from those structured fields), never as a result; no free text from the record is displayed.
4. Prints the **Options** block: every option of the record in plain words, `*` for each that differs from what `verify` uses by default.
5. With the bundle (`--bundle`, or `bundle.json` in `--archive`): compares the SHA-256 and size of its bytes with the record. When they differ and the keys match, it also says what the given bytes verify as, "for information only": the record says nothing about those bytes.
6. With the keys (`--trusted-keys`, or `pinned-keys.json` in `--archive`): compares the set of (role, thumbprint) with the record. A file with the same keys in another layout is accepted and said so.
7. With `--archive`: lists every member and whether it is covered by the signature. The statement holds the SHA-256 of `bundle.json`, `trusted-keys.json`, `pinned-keys.json`, `report.json` and `report.html` exactly as written, so a changed or missing member is a difference; `record.jws` must be the record being checked (the same bytes, or the same signed header and statement with the other valid ECDSA signature `(r, n - s)`, which anyone can compute and which is named as such); `MANIFEST.txt` and any other member are named as not covered by the signature and decide nothing.
8. With bundle and keys: re-runs the verification with the recorded options and compares the verdict, the outcome, the key trust, the exit code, the counts and every check's status and reason code with the record, listing each difference. It also compares the hash of the new report with the recorded one, but only reports the result: the report names where each key came from (for example a file name), so giving the keys in another form changes the report text without changing any result.
9. When the recorded options differ from the defaults, it also verifies the bundle with the default options and the same keys, and prints that verdict: it is what you get when you run `verify BUNDLE --trusted-keys KEYS` yourself. With `--defaults`, a default-options verdict other than the recorded one is a difference (exit 1).

The RESULT line always repeats the recorded verdict and the key trust ("the recorded verdict is FAILED, keys supplied in the bundle, not pinned; no key was pinned"), and, when the record's options differ from the defaults, lists them and the verdict with the default options. When the record was made by another version of `ap2-evidence`, the output says so. A newer version can legitimately differ (a new check, a corrected one); to reproduce exactly, run the version named in the record.

Given a JSON file in place of the record (for example the bundle), `record check` says that it looks like an evidence bundle, not a record.

### Exit codes

| Command | Code | Meaning |
| :-- | :-- | :-- |
| `record make` | 0, 1, 3 | The record was written; the code is the verdict's (`VERIFIED`, `FAILED`, `INCOMPLETE`). |
| `record make` | 2 | Unreadable input, wrong command line, or an option that is refused (`--skew` above 86400, as in `verify`); nothing was signed. |
| `record check` | 0 | The record is genuine and reproducible: the signature is valid (and by the key you supplied, if you did), the bundle, keys and archive match, and the re-run with the signer's options gives the same verdict, outcome, counts and checks. It does not mean that the evidence is good: the recorded verdict, which may be `FAILED` or `INCOMPLETE`, is on the RESULT line. |
| `record check` | 1 | The signature is valid, but the bundle bytes, the keys, the archive or the re-run differ from the record; with `--defaults`, also when the default options give another verdict than the record. |
| `record check` | 3 | The signature is valid, but the verification was not re-run because the bundle or the keys were not given. |
| `record check` | 4 | The signature is not valid, or it is valid but made by a different key than `--signer-key`. The signature is checked over the signed bytes before the statement is read, so a record whose bytes were changed after signing is exit 4 whenever its header can be read, also when the change leaves the statement unreadable. |
| `record check` | 2 | Unreadable input: the record is not a JWS at all (no readable header), the bundle, keys or archive cannot be read, the archive is damaged or unsafe (one line on stderr, never a traceback), or a validly signed statement is not in this format. |
| `record new-key` | 0, 2 | Written; or not written (the file exists, or it cannot be created). |

A pipeline that needs both a genuine record and good evidence runs both, and needs both to exit 0:

```text
ap2-evidence record check purchase.record.jws --bundle purchase.bundle.json --trusted-keys keys.json --signer-key signer.jwk --defaults && ap2-evidence verify purchase.bundle.json --trusted-keys keys.json --require-pinned
```

## The record

A record is one line of text: a compact JWS (`header.payload.signature`, RFC 7515) signed with ES256 (ECDSA P-256 with SHA-256, signature as raw `r||s`).

**Header** (canonical JSON, see below):

| Member | Value |
| :-- | :-- |
| `alg` | `ES256` |
| `typ` | `ap2-evidence-record+jws` |
| `kid` | RFC 7638 thumbprint of `jwk` |
| `jwk` | the signer's public key with exactly the members `crv`, `kty`, `x` and `y`; a `jwk` with any other member (`kid`, `use`, `x5c`, a name) or without one of these is a signature failure, so nothing in the header can name the signer |

**Payload**: the canonical JSON of the statement. Its schema is [`schemas/record.schema.json`](https://github.com/lifst-coder/ap2-evidence/blob/main/src/ap2_evidence/schemas/record.schema.json), installed with the package (`ap2_evidence/schemas/`).

| Member | Content |
| :-- | :-- |
| `record_version` | `ap2-evidence-record/2` (the only version this release reads) |
| `tool` | `name` (`ap2-evidence`) and `version` |
| `ap2` | the AP2 `version` (`0.2`) and the `upstream_repository` and `upstream_commit` this tool version was written against |
| `verified_at` | when the verification ran, UTC to the second, by the signing computer's clock |
| `time_source` | always `signer_clock`, so that nobody reads `verified_at` as an independent timestamp |
| `bundle` | `sha256` (lowercase hex) of the bundle file's exact bytes, and its `size` in bytes |
| `trusted_keys` | `file_sha256`: SHA-256 of the `--trusted-keys` file as read, or `null`; `keys`: every pinned key (from `--trusted-keys` and the role flags) as `role`, `kid` (or `null`) and `thumbprint`, sorted by role then thumbprint, without duplicates |
| `options` | every option that changes the result, exactly as passed to the verifier: `skew_seconds`, `at` (Unix seconds or `null`), `require_pinned`, `expected` (`checkout` / `payment` `aud` and `nonce`, `agent_key` as a public JWK, `checkout_id`, `merchant_id`, `total` and `require_constraints`, only those given) and `history` (`prior_total`, `prior_uses`, only those given). Amounts are `{"amount": minor units, "currency": "USD"}` with the code in upper case; constraint types are de-duplicated in the order given. |
| `result` | `verdict`, `outcome`, `key_trust` (`pinned`, `bundle`, `mixed` or `none`), `exit_code`, `summary` (counts per status) and `checks`: every check in report order as `id`, `status` and `reason` (the reason code, `null` for most passes). There is no free text: `record check` writes the words itself, and refuses a statement whose verdict, exit code, counts or key trust disagree with its checks and keys. |
| `report` | `sha256` of the canonical JSON report with `omitted_members` (`generated_at`) removed, the `canonicalisation` name (`ap2-evidence-c14n/1`) and the report `schema_version` |
| `files` | `name`, `sha256` and `size` of the bytes `record make` writes as `pinned-keys.json` (when keys were pinned), `report.json` and `report.html`, so that each archive member a reader opens is covered by the signature |
| `signer` | `thumbprint` of the header's `jwk` |
| `scope` | a fixed sentence stating the limits, so that a reader of the raw JSON sees them |

**What stays out.** Nothing read from inside the evidence is copied into the statement: no merchant names, amounts, checkout ids, notes, token text or report wording. The bundle appears only as its hash and size and the report only as its hash, so a record can be shown without disclosing the purchase, and a hostile bundle cannot place text in a statement you sign. Also left out: file names and paths, user and computer names, the command line and the operating system. The values in `options` (expected ids, `aud`, `nonce`, the agent key) are what the person running the verifier asserted, not evidence content; they are needed to re-run the verification. The `kid` values come from your own keys file.

### Canonical JSON (`ap2-evidence-c14n/1`)

Used for the record header, the statement, and the report before it is hashed. The canonical form of a JSON value is the UTF-8 encoding of Python's `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)`:

- no whitespace outside strings; members separated by `,` and names from values by `:`;
- object members sorted by name, comparing names as sequences of Unicode code points;
- in strings, the quotation mark, backslash, backspace, form feed, line feed, carriage return and tab written as their two-character backslash escapes, and every other character outside U+0020 to U+007E written as a backslash-u escape with four lowercase hexadecimal digits (a UTF-16 surrogate pair for characters above U+FFFF), so the output is pure ASCII; `/` is not escaped;
- integers in decimal without leading zeros or a plus sign; `true`, `false`, `null` as written.

The documents hashed by this tool contain no floating-point numbers (a NaN or infinity is refused). This form agrees with RFC 8785 (JCS) for data without floating-point numbers whose strings hold only U+0020 to U+007E. It is not JCS in general: JCS writes other characters (U+007F and above) as UTF-8 instead of escaping them, and sorts names by UTF-16 code units.

The report hash is `SHA-256(canonical(report without "generated_at"))`, where the report is the object `verify --format json` prints. In Python:

```python
import hashlib, json

report = json.load(open("report.json", encoding="utf-8"))
report.pop("generated_at")
canonical = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
print(hashlib.sha256(canonical.encode("ascii")).hexdigest())
```

### Same inputs, same statement, different signatures

Two runs with the same bundle, keys, options, tool version and the same verification time give the same statement bytes, so the same JWS header and payload. The signatures differ, because ECDSA uses a fresh random number for every signature. Both verify. Compare records by their payload, not by the whole token.

## The archive

`record make --archive FILE.zip` writes a zip with these members, always in this order and under these names (names never come from the evidence or from your file names):

| Member | Content |
| :-- | :-- |
| `MANIFEST.txt` | each other member with its SHA-256 and size, and how to check the archive again; not signed, a convenience for reading the archive without this tool |
| `record.jws` | the record |
| `bundle.json` | the bundle bytes exactly as read, unchanged |
| `trusted-keys.json` | the `--trusted-keys` file exactly as read (only if one was given) |
| `pinned-keys.json` | every pinned key as a trusted-keys file, including keys given with `--issuer-key`, `--merchant-key` and `--processor-key` (only if there were pinned keys) |
| `report.json` | the JSON report (its `generated_at` is the record's `verified_at`) |
| `report.html` | the HTML report |

Every member has the fixed time 1980-01-01 00:00:00, the same attributes on every platform, and deflate compression, so two archives of the same record are identical byte for byte (given the same zlib). What is signed is `record.jws`: it names the SHA-256 of `bundle.json`, `trusted-keys.json`, `pinned-keys.json`, `report.json` and `report.html` and the thumbprints of the pinned keys, and `record check --archive` compares every member with it. `MANIFEST.txt` is not signed: anyone who changes a member can change its line too, so `record check` names it as not covered by the signature and does not use it to decide anything. A member with any other name is listed as not covered and not read.

The record covers the exact bytes of the bundle file. Anything that rewrites the file changes them, including a checkout that converts line endings (Git on Windows with `core.autocrlf=true` turns LF into CRLF), so a bundle copied that way no longer matches its record. Keep the bundle file as received, or the archive, which holds it unchanged.

**Reading an archive safely.** `record check --archive` reads the zip in memory and never extracts anything to disk. It refuses the whole archive (exit 2) if a member name is absolute, contains `..`, a backslash, a colon or a control character, or is a folder; if two members have the same name (also when they differ only in case); if a member is encrypted, a symbolic link, or compressed with anything but stored or deflate; if a member is larger than its limit (`bundle.json` and `trusted-keys.json` 8 MiB like a bundle file, `pinned-keys.json` 1 MiB like a key file, other members 16 MiB); if a member above 1 MiB is compressed more than 200 to 1; if the archive has more than 16 members, is larger than 64 MiB or its members add up to more than 64 MiB. Members with other, harmless names are listed as not covered by the signature and not read.

## Worked example

Real output, from a copy of the official AP2 sample bundle (`tests/fixtures/upstream-sdk/samples_hnp_card/bundle.json` saved as `purchase.bundle.json`, its `trusted_keys.json` as `keys.json`). Your thumbprints and times will differ. The byte count and SHA-256 below are those of the file with LF line endings, as it is in the repository; a checkout that converts line endings to CRLF gives other bytes and another SHA-256 (see "The archive").

```text
$ ap2-evidence record new-key --out signer.pem --public-out signer.jwk
wrote signer.pem (EC P-256 private key, PKCS#8 PEM, not encrypted)
wrote signer.jwk (public JWK)
public key thumbprint (RFC 7638): w_g6DRoeceEiE5DwgGuQpBlvKtQSP9N1eIhF0LeyUXs
note: on Windows the file has the permissions of its folder; keep it in a folder only you can read.
Keep signer.pem private: anyone who has it can sign records as you; give others only the public key or its thumbprint.
```

```text
$ ap2-evidence record make purchase.bundle.json --trusted-keys keys.json --signing-key signer.pem --out purchase.record.jws --archive purchase.archive.zip
wrote purchase.record.jws (VERDICT: VERIFIED)
wrote purchase.archive.zip (7 members, listed in MANIFEST.txt)
record: ap2-evidence-record/2, ES256, signed by key thumbprint w_g6DRoeceEiE5DwgGuQpBlvKtQSP9N1eIhF0LeyUXs
bundle: SHA-256 fed8e8d47fd9063d27a1c0b92eb1bdc4e58c50ec3292447917cadf756094a2ae (7235 bytes)
pinned keys: 3 (mandate_issuer 1, merchant 1, payment_processor 1)
result: VERIFIED, outcome success, keys: pinned; 72 pass, 0 fail, 0 warn, 14 skip
verified at: 2026-11-28T16:02:38Z (this computer's clock, not an independent timestamp)
Options (recorded and used again by 'record check'; * marks an option that differs from what 'verify' uses by default; all are the defaults):
    time tolerance (--skew): 300 seconds (the default)
    time of verification (--at): not given, so whether the mandates were valid at a given time was not checked (the default)
    only pinned keys accepted (--require-pinned): no (the default)
    expectations of the person who ran it (--expect-..., --require-constraint): none (the default)
    earlier spend under the mandate (--prior-total, --prior-uses): not given (the default), so a budget or use limit stays not verified
check it with: ap2-evidence record check --archive purchase.archive.zip --signer-key YOUR_PUBLIC_KEY
Limits:
  - The time in the record is the signer's own clock, not an independent timestamp.
  - A record shows what the tool found for these bytes with these keys; it does not show that the keys belong to the parties named.
  - A record signed by a party to the dispute is that party's statement.
```

The exit code is 0, the verdict's. Checking the archive with the signer's public key:

```text
$ ap2-evidence record check --archive purchase.archive.zip --signer-key signer.jwk
Signature: valid (ES256).
Signer: key thumbprint w_g6DRoeceEiE5DwgGuQpBlvKtQSP9N1eIhF0LeyUXs; the signer key matches the one you supplied.
Record (the signer's statement, checked below): made with ap2-evidence 0.2.0.dev0 at 2026-11-28T16:02:38Z (the signer's clock); it says verdict VERIFIED, outcome success, keys pinned.
Options (chosen by the signer and used for the re-run; * marks an option that differs from what 'verify' uses by default; all are the defaults):
    time tolerance (--skew): 300 seconds (the default)
    time of verification (--at): not given, so whether the mandates were valid at a given time was not checked (the default)
    only pinned keys accepted (--require-pinned): no (the default)
    expectations of the person who ran it (--expect-..., --require-constraint): none (the default)
    earlier spend under the mandate (--prior-total, --prior-uses): not given (the default), so a budget or use limit stays not verified
Bundle (archive bundle.json): SHA-256 fed8e8d47fd9063d27a1c0b92eb1bdc4e58c50ec3292447917cadf756094a2ae (7235 bytes) matches the record.
Pinned keys (archive pinned-keys.json): the same 3 key(s) as in the record.
Archive members:
  MANIFEST.txt: not covered by the signature; a convenience listing for reading the archive without this tool, it decided nothing here
  record.jws: the record checked here
  bundle.json: covered by the signature; its SHA-256 matches the record
  trusted-keys.json: covered by the signature; its SHA-256 matches the record
  pinned-keys.json: covered by the signature; its SHA-256 matches the record
  report.json: covered by the signature; its SHA-256 matches the record
  report.html: covered by the signature; its SHA-256 matches the record
Re-run: ap2-evidence 0.2.0.dev0 with the signer's options gives verdict VERIFIED, outcome success, keys: pinned; 72 pass, 0 fail, 0 warn, 14 skip.
All 86 checks, the verdict, the outcome, the key trust, the exit code and the counts are the same as recorded.
Report hash: the same as recorded.
The signer used the options 'verify' uses by default, so this re-run is what you get with 'verify BUNDLE --trusted-keys KEYS' yourself.
RESULT: RECORD VALID AND REPRODUCED (exit 0); the recorded verdict is VERIFIED, keys pinned. Exit 0 means the record is genuine and gives the same result again, not that the evidence is good.
Limits:
  - The time in the record is the signer's own clock, not an independent timestamp.
  - A record shows what the tool found for these bytes with these keys; it does not show that the keys belong to the parties named.
  - A record signed by a party to the dispute is that party's statement.
```

The same record against a bundle in which one byte was changed afterwards (exit 1):

```text
$ ap2-evidence record check purchase.record.jws --bundle tampered.bundle.json --trusted-keys keys.json --signer-key signer.jwk
Signature: valid (ES256).
Signer: key thumbprint w_g6DRoeceEiE5DwgGuQpBlvKtQSP9N1eIhF0LeyUXs; the signer key matches the one you supplied.
Record (the signer's statement, checked below): made with ap2-evidence 0.2.0.dev0 at 2026-11-28T16:02:38Z (the signer's clock); it says verdict VERIFIED, outcome success, keys pinned.
Options (chosen by the signer and used for the re-run; * marks an option that differs from what 'verify' uses by default; all are the defaults):
    time tolerance (--skew): 300 seconds (the default)
    time of verification (--at): not given, so whether the mandates were valid at a given time was not checked (the default)
    only pinned keys accepted (--require-pinned): no (the default)
    expectations of the person who ran it (--expect-..., --require-constraint): none (the default)
    earlier spend under the mandate (--prior-total, --prior-uses): not given (the default), so a budget or use limit stays not verified
Pinned keys (--trusted-keys): the same 3 key(s) as in the record (the same file as at signing time).
For information only: the bytes you gave (not the ones the record is about) verify now with the signer's options as FAILED. The record says nothing about these bytes; verify them yourself to rely on them.
Differences (1):
  - bundle (--bundle): SHA-256 5fe6a4e04c900c020e6ec0cfd8e82fab9999ee0eb4ebe795f83872c6ff03c509 (7235 bytes), but the record names fed8e8d47fd9063d27a1c0b92eb1bdc4e58c50ec3292447917cadf756094a2ae (7235 bytes): these are not the bytes that were verified
RESULT: RECORD VALID BUT NOT REPRODUCED: 1 difference(s) (exit 1); the recorded verdict is VERIFIED, keys pinned.
Limits:
  - The time in the record is the signer's own clock, not an independent timestamp.
  - A record shows what the tool found for these bytes with these keys; it does not show that the keys belong to the parties named.
  - A record signed by a party to the dispute is that party's statement.
```

The same record checked with a public key that is not the signer's (exit 4):

```text
$ ap2-evidence record check purchase.record.jws --bundle purchase.bundle.json --trusted-keys keys.json --signer-key other.jwk
Signature: valid signature by a different key than the one you supplied. Key in the record: w_g6DRoeceEiE5DwgGuQpBlvKtQSP9N1eIhF0LeyUXs; your --signer-key: 0UaqLHz1GlWsaiF0iLo_AV5AnJnplnv1OEGjLmJT8tY.
RESULT: SIGNED BY A DIFFERENT KEY THAN THE ONE YOU SUPPLIED (exit 4): this record was not signed by the holder of your key.
Limits:
  - The time in the record is the signer's own clock, not an independent timestamp.
  - A record shows what the tool found for these bytes with these keys; it does not show that the keys belong to the parties named.
  - A record signed by a party to the dispute is that party's statement.
```

A record of defective evidence is made the same way. For `examples/demo-tamper-amount.bundle.json` the record says `FAILED`, the command exits 1, and `record check` of that record with that bundle exits 0, because it reproduces; its RESULT line says "the recorded verdict is FAILED, keys supplied in the bundle, not pinned; no key was pinned".

## Checking a record you received

You were sent `purchase.archive.zip` (or a record and a bundle) by someone who says "we verified this".

1. **Get the signer's public key yourself**, from a source you trust: their website, a contract, an earlier exchange. Do not take it from the archive or from the same e-mail; a key sent along with the record only shows that whoever sent it also signed it.
2. **Install `ap2-evidence`**, ideally the version named in the record: for a released version `pipx install ap2-evidence==VERSION`. A development version (a version ending in `.dev0`, such as `0.2.0.dev0`) is not on PyPI, so that command fails for it. Install the development version instead (`pipx install git+https://github.com/lifst-coder/ap2-evidence`, see the README's *Development version*) and expect differences to be listed: `record check` re-runs with the version you have and names every check whose result differs from the record ("not run by this tool version", "recorded ..., now ..."), so a different version never passes silently. If you need that exact build, ask the signer which commit of the repository it was made from and install `git+https://github.com/lifst-coder/ap2-evidence@COMMIT`.
3. **Run** `ap2-evidence record check --archive purchase.archive.zip --signer-key their-key.jwk`. Exit 0 means: the record was signed by that key, the archive holds the bundle, keys and reports it names, and running the verification again with the signer's options gives the same verdict and checks. It does not mean the evidence is good: read the recorded verdict on the RESULT line. The options are the signer's choice; read the Options block, and where options differ from the defaults, the verdict with the default options, which is what your own `verify` run with these keys gives. Add `--defaults` to make a different default-options verdict an exit 1.
4. **Decide about the keys.** The record says which keys were pinned, by thumbprint. Whether those keys really belong to the agent provider, the merchant and the payment processor is not something the record shows. Get those keys (or their thumbprints) from the parties themselves and compare, or verify the bundle with keys you obtained: `ap2-evidence verify bundle.json --trusted-keys your-keys.json` after extracting `bundle.json` from the archive.
5. **Read the report.** `report.html` and `report.json` in the archive are the reports the signer's run wrote; `record check` confirms that they are the files the record names ("covered by the signature; its SHA-256 matches the record"). They show the signer's options and keys; your own `verify` run gives you yours.

## Limits

- **The time is the signer's clock.** `verified_at` is whatever the signing computer's clock said. It is not an independent timestamp, and a signer can set it to any value. A record shows what was found, not when.
- **The options are the signer's.** A record reproduces with the options it records. A record made with a wide time tolerance, a past `--at`, an asserted earlier spend or chosen expectations reproduces just as well; `record check` lists those options and the verdict with the default options, but whether they were right is for you to judge.
- **A record shows what the tool found for these bytes with these keys.** It does not show that the pinned keys belong to the parties they are pinned for, that the bundle is the evidence of the purchase in dispute, or that the tool is right; the same limits as for any report apply (see the Limits section of every report).
- **A record signed by a party to the dispute is that party's statement.** A merchant signing a record of its own evidence states what its verifier found; the other side can check and re-run it, and should. A record issued by a third party with no stake in the dispute carries that party's word instead.
- **One bundle, verified alone.** A record says nothing about other bundles: not whether the same payment mandate or checkout was also used for another payment, not whether a budget was exceeded across payments. See [One bundle, verified alone](#record-make).
- **The signer's key is only a key.** The record names it by thumbprint. Who holds it is established outside the tool.
- **Keys rotate; records do not track it.** A record shows which keys were pinned at signing time. It does not show whether a key was revoked before or after.

### Possible later additions (not implemented)

Two existing mechanisms would address the time limit without trusting the signer's clock:

- **An RFC 3161 timestamp.** The signer sends the SHA-256 of `record.jws` to a timestamping authority, which returns a signed token stating that this hash existed at a given time. Kept next to the record (for example as `record.tsr` in the archive), it shows the record existed no later than that time, on the authority's word rather than the signer's.
- **A transparency log entry.** The signer appends the hash of the record to a public append-only log (for example a Sigstore Rekor instance) and keeps the inclusion receipt. Anyone can then see that the record was logged by a given time and that it was not replaced later, and a signer cannot quietly issue a second, different record for the same bundle.

Both need a network service at signing time, which is why this offline tool does not do it today.
