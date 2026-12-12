# Milliframe SDK delivery examples

Run two source-only clients against the same synthetic PDF redaction responses.
The Python and TypeScript examples exercise a narrow part of the v1 interface.
They demonstrate the calls below in isolation. No package or service is
released here. Applications using a full SDK should keep their existing dependency.

## Try it offline

Use Python 3.10+, Node.js 24 and Gitleaks. Run these commands from the project root.

```sh
python3 -B tests/test_client.py
node tests/client.mjs
make check
```

The first two commands run the examples. The last repeats both, compares the
Apache licenses and scans the checkout for secrets. The clients require an
explicit transport. The tests supply responses in memory. No network, uploads,
account, real keys or service charges are involved.

[Python](tests/test_client.py) and [TypeScript](tests/client.mjs) show the
request and the checks. Ask for `model="doc-redact"` and `payload=True`
in Python or `model: 'doc-redact'` and `payload: true` in TypeScript.
Check the action before using the payload. Both examples have `ok: false`.

| Example | Recommended action | Expected result |
| --- | --- | --- |
| [Accepted](fixtures/accepted.json) | `release_redacted_document` | One `redacted_pdf` payload matching the named SHA-256 digest |
| [Encrypted input](fixtures/refused.json) | `do_not_release` | A `refused` verdict with reason `ENCRYPTED_DOCUMENT` and no payload |

The dates and model versions are invented for these tests. The short UTF-8 strings in each example represent file bytes without a trailing
newline. They are stand-ins for PDFs. The clients check input, result, request,
receipt and file hashes for these examples. A hash match establishes byte
identity. Redaction quality and signature verification need separate checks.
The examples use unsigned receipts, ASCII field names, integer values and
default settings for one model. They do not process documents.

## Retry and download

The [job response](fixtures/job.json) uses a synthetic URL. The tests attach
the accepted receipt and simulate a temporary HTTP 503 followed by success.
The clients retry once with the same source URI, pinned model, request body
and idempotency key. Without a key or on `not_open` they stop on the first failure.
Use a fresh key for a different request.

- Python uses `Client.create_job` and `client.download_output(job, artifact="redacted_pdf")`.
- TypeScript uses `MilliframeClient.createJob` and `client.downloadOutput(job, { artifact: 'redacted_pdf' })`.

## Compare another checkout

Run the shared tests against a trusted source tree with the same directory layout.
This command executes code from the supplied checkout. Use an absolute path.

```sh
make compatibility PREVIOUS="$SDK_SOURCE"
```

The shared cases cover acceptance, refusal, wrong part names, changed inputs
and outputs, keyed retry, unkeyed failure, a closed service and corrupted downloads.
Additional checks in the new examples reject a missing named digest, an input
digest reused as an output, an output bound to a refusal, duplicate PDF parts
and an `ok` value that contradicts the verdict.
These tests cover the illustrated calls only. No server, installation or registry
is tested. With TypeScript 6 available, run `make typecheck` for strict type checks.

## License

[Apache License 2.0](LICENSE). The two multipart readers come from Milliframe
SDKs revision `c4e2ee8b64487be1cd3d28fed945068f96af185b`, also under Apache 2.0.
