"""Replay synthetic v1 messages entirely in memory against a chosen SDK source tree."""
import io
import json
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(sys.argv.pop(1)).resolve() if len(sys.argv) > 1 else ROOT
sys.path.insert(0, str(SOURCE / "python/src"))

import milliframe as sdk

assert Path(sdk.__file__).resolve() == SOURCE / "python/src/milliframe/__init__.py"
BASE = "https://example.invalid"


def fixture(name):
    return json.loads((ROOT / "fixtures" / f"{name}.json").read_text())


def response(body, content_type="application/json"):
    stream = io.BytesIO(body)
    stream.status = 200
    stream.headers = {"Content-Type": content_type}
    return stream


def analyze(case, name="redacted_pdf", copies=1):
    parts = [
        '--part', 'Content-Disposition: form-data; name="event"',
        'Content-Type: application/json', '', json.dumps(case["event"])
    ]
    for _ in range(copies if case["output"] is not None else 0):
        parts.extend([
            '--part', f'Content-Disposition: form-data; name="{name}"; filename="result.pdf"',
            'Content-Type: application/pdf', '', case["output"]
        ])
    body = "\r\n".join([*parts, "--part--", ""]).encode()
    reply = response(body, "multipart/form-data; boundary=part")
    with patch("urllib.request.urlopen", return_value=reply):
        client = make_client("self_hosted")
        return client.analyze(file=case["input"].encode(), filename="input.pdf", model="doc-redact", payload=True)


def job():
    data = fixture("job")
    data["custody"] = fixture("accepted")["event"]["custody"]
    return data


def make_client(runtime="cloud"):
    if SOURCE == ROOT:
        return sdk.Client(transport=lambda request: urllib.request.urlopen(request), base_url=BASE)
    return sdk.Client(api_key="unused", runtime=runtime, base_url=BASE, max_retries=1, retry_backoff_sec=0)


def unavailable(code="busy"):
    body = io.BytesIO(json.dumps({"error": code}).encode())
    return urllib.error.HTTPError(BASE, 503, "Unavailable", {}, body)


class ClientTests(unittest.TestCase):
    def test_redacted(self):
        case = fixture("accepted")
        result = analyze(case)
        self.assertFalse(result.event.ok)
        self.assertEqual(result.event.recommended_action, "release_redacted_document")
        self.assertEqual(result.payload.name, "redacted_pdf")
        self.assertEqual(result.payload.data, case["output"].encode())
        self.assertEqual(result.payload.sha256, result.event.custody.outputs_sha256["redacted_pdf"])

    def test_refusal(self):
        result = analyze(fixture("refused"))
        self.assertFalse(result.event.ok)
        self.assertEqual(result.event.recommended_action, "do_not_release")
        self.assertEqual(result.event.models["doc-redact"]["verdict"], "refused")
        self.assertEqual(result.event.reason_codes[0].code, "ENCRYPTED_DOCUMENT")
        self.assertIsNone(result.payload)

    def test_wrong_part(self):
        with self.assertRaises(sdk.VerificationError) as error:
            analyze(fixture("accepted"), "other")
        self.assertIn("outputs_sha256.other is not bound", error.exception.problems)

    def test_changed_bytes(self):
        case = fixture("accepted")
        case["output"] += "!"
        with self.assertRaises(sdk.VerificationError) as error:
            analyze(case)
        self.assertIn("redacted_pdf' SHA-256 mismatch", str(error.exception.problems))

    def test_changed_input(self):
        case = fixture("accepted")
        case["input"] += "!"
        with self.assertRaises(sdk.VerificationError) as error:
            analyze(case)
        self.assertIn("Input SHA-256 mismatch", str(error.exception.problems))

    def test_retry_and_download(self):
        client = make_client()
        reply = response(json.dumps(job()).encode())
        pdf = fixture("accepted")["output"].encode()
        with patch("urllib.request.urlopen", side_effect=[unavailable(), reply, response(pdf)]) as send:
            result = client.create_job(source_uri=job()["source_uri"], model="doc-redact@2026.12.0",
                                       idempotency_key="example-001")
            self.assertEqual(client.download_output(result, artifact="redacted_pdf"), pdf)
        first, retry, download = [call.args[0] for call in send.call_args_list]
        self.assertEqual(first.data, retry.data)
        for request in (first, retry):
            self.assertEqual(request.full_url, BASE + "/v1/analyze")
            self.assertEqual(request.get_header("Idempotency-key"), "example-001")
            self.assertEqual(json.loads(request.data)["source_uri"], job()["source_uri"])
            self.assertEqual(json.loads(request.data)["model_versions"], job()["model_versions"])
        self.assertEqual(download.full_url, BASE + "/output.pdf")

    def test_no_retry_without_key(self):
        with patch("urllib.request.urlopen", side_effect=unavailable()) as send:
            with self.assertRaises(sdk.ServiceUnavailableError):
                make_client().create_job(source_uri=job()["source_uri"], model="doc-redact")
            self.assertEqual(send.call_count, 1)

    def test_no_retry_when_closed(self):
        with patch("urllib.request.urlopen", side_effect=unavailable("not_open")) as send:
            with self.assertRaises(sdk.ServiceUnavailableError):
                make_client().create_job(source_uri=job()["source_uri"], model="doc-redact",
                                         idempotency_key="example-001")
            self.assertEqual(send.call_count, 1)

    def test_changed_download(self):
        with patch("urllib.request.urlopen", return_value=response(b"changed")):
            with self.assertRaisesRegex(sdk.MilliframeError, "redacted_pdf.*failed SHA-256"):
                make_client().download_output(sdk.BatchJob.from_dict(job()), artifact="redacted_pdf")


if SOURCE == ROOT:
    class DeliveryTests(unittest.TestCase):
        def test_duplicate_pdf(self):
            with self.assertRaisesRegex(ValueError, "Two parts are named .*redacted_pdf"):
                analyze(fixture("accepted"), copies=2)

        def test_inconsistent_ok(self):
            for name in ("accepted", "refused"):
                with self.subTest(name=name):
                    case = fixture(name)
                    event = case["event"]
                    event["ok"] = True
                    receipt = event["custody"]
                    receipt["outputs_sha256"]["result"] = sdk.compute_event_result_sha256(event)
                    receipt["digest_sha256"] = sdk.compute_custody_digest(receipt)
                    with self.assertRaisesRegex(sdk.VerificationError, "ok=false"):
                        analyze(case)

        def test_inconsistent_state(self):
            for name in ("accepted", "refused"):
                with self.subTest(name=name):
                    case = fixture(name)
                    event = case["event"]
                    event["models"]["doc-redact"]["state"] = "refused" if name == "accepted" else "analyzed"
                    receipt = event["custody"]
                    receipt["outputs_sha256"]["result"] = sdk.compute_event_result_sha256(event)
                    receipt["digest_sha256"] = sdk.compute_custody_digest(receipt)
                    with self.assertRaisesRegex(sdk.VerificationError, "Inconsistent"):
                        analyze(case)

        def test_missing_digest(self):
            data = job()
            del data["custody"]["outputs_sha256"]["redacted_pdf"]
            with patch("urllib.request.urlopen") as send:
                with self.assertRaisesRegex(sdk.VerificationError, "redacted_pdf"):
                    make_client().download_output(sdk.BatchJob.from_dict(data), artifact="redacted_pdf")
                send.assert_not_called()

        def test_refusal_with_bound_output(self):
            case = fixture("refused")
            case["output"] = "unwanted"
            receipt = case["event"]["custody"]
            receipt["outputs_sha256"]["redacted_pdf"] = sdk.sha256_bytes(case["output"].encode())
            receipt["digest_sha256"] = sdk.compute_custody_digest(receipt)
            with self.assertRaisesRegex(sdk.VerificationError, "redacted_pdf"):
                analyze(case)

        def test_returned_input_as_output(self):
            data = job()
            receipt = data["custody"]
            receipt["outputs_sha256"]["redacted_pdf"] = receipt["input_sha256"]
            receipt["digest_sha256"] = sdk.compute_custody_digest(receipt)
            with patch("urllib.request.urlopen") as send:
                with self.assertRaisesRegex(sdk.VerificationError, "redacted_pdf"):
                    make_client().download_output(sdk.BatchJob.from_dict(data), artifact="redacted_pdf")
                send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
