"""Source-only v1 delivery example. Requests use a caller-supplied transport."""
import hashlib
import json
from dataclasses import dataclass
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request

from ._multipart import form_data_boundary, read_form_data

PDF = "redacted_pdf"
MODEL = "doc-redact"
RESULT_FIELDS = ("fused_verdict", "ok", "recommended_action", "reason_codes",
                 "models", "model_versions", "unavailable_modalities")
BOUND_FIELDS = ("input_sha256", "output_sha256", "outputs_sha256",
                "bundle_sha256s", "pipeline_sha256s", "params_sha256")


class MilliframeError(Exception):
    pass


class VerificationError(MilliframeError):
    def __init__(self, problem):
        self.problems = (problem,)
        super().__init__(problem)


class ServiceUnavailableError(MilliframeError):
    pass


def sha256_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _digest(obj):
    return sha256_bytes((json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=2,
                                    allow_nan=False) + "\n").encode())


def compute_custody_digest(receipt):
    return _digest({"schema": "milliframe.custody.v1",
                    **{key: receipt[key] for key in BOUND_FIELDS}})


def compute_event_result_sha256(event):
    return _digest({key: event[key] for key in RESULT_FIELDS})


def _verify_receipt(receipt):
    params = {"models": [MODEL], "model_options": {MODEL: {}}, "output": "both", "mode": "enforce"}
    if receipt["params_sha256"] != _digest(params) or receipt["digest_sha256"] != compute_custody_digest(receipt):
        raise VerificationError("Request or receipt digest mismatch")


@dataclass(frozen=True)
class Payload:
    name: str
    data: bytes
    sha256: str


@dataclass(frozen=True)
class Analysis:
    event: SimpleNamespace
    payload: Payload | None


def _decode(parts, source):
    by_name = {part.name: part for part in parts}
    event = json.loads(by_name.pop("event").data)
    receipt = event["custody"]
    outputs = receipt["outputs_sha256"]
    _verify_receipt(receipt)
    if receipt["input_sha256"] != sha256_bytes(source):
        raise VerificationError("Input SHA-256 mismatch")
    if outputs["result"] != compute_event_result_sha256(event):
        raise VerificationError("Result SHA-256 mismatch")
    for name in by_name:
        if name != PDF:
            raise VerificationError(f"outputs_sha256.{name} is not bound")

    answer = event["models"][MODEL]
    action = event["recommended_action"]
    verdict = event["fused_verdict"]
    if event.get("ok") is not False:
        raise VerificationError("Expected ok=false for a flagged or blocked document")
    payload = None
    decision = (answer.get("state"), answer["verdict"], action, verdict)
    if decision == ("refused", "refused", "do_not_release", "block"):
        if by_name or set(outputs) != {"result"} or answer.get("output") is not None:
            raise VerificationError("Refusal cannot include redacted_pdf")
    elif decision == ("analyzed", "redacted", "release_redacted_document", "flag_segment"):
        if PDF not in by_name or set(outputs) != {"result", PDF}:
            raise VerificationError("Missing redacted_pdf or invalid output names")
        data = by_name[PDF].data
        digest = sha256_bytes(data)
        if digest != outputs[PDF] or digest != answer["output"]["sha256"] or data == source:
            raise VerificationError("Output 'redacted_pdf' SHA-256 mismatch or unchanged input")
        payload = Payload(PDF, data, digest)
    else:
        raise VerificationError("Inconsistent redaction state, verdict or action")
    event["custody"] = SimpleNamespace(**receipt)
    event["reason_codes"] = [SimpleNamespace(**code) for code in event["reason_codes"]]
    return Analysis(SimpleNamespace(**event), payload)


class BatchJob(SimpleNamespace):
    @classmethod
    def from_dict(cls, data):
        return cls(**data)


class Client:
    def __init__(self, *, transport, base_url):
        self._send = transport
        self._base = base_url.rstrip("/")

    def analyze(self, *, file, filename, model, payload):
        if model != MODEL or not payload:
            raise ValueError("Expected doc-redact with payload=True")
        request = Request(self._base + "/v1/analyze?models=doc-redact", data=file,
                          headers={"Content-Type": "application/pdf", "Accept": "multipart/form-data"})
        with self._send(request) as response:
            boundary = form_data_boundary(response.headers["Content-Type"])
            if not boundary:
                raise VerificationError("Expected multipart response")
            return _decode(read_form_data(response.read(), boundary), file)

    def create_job(self, *, source_uri, model, idempotency_key=None):
        name, _, version = model.partition("@")
        if name != MODEL:
            raise ValueError("Expected doc-redact")
        body = {"source_uri": source_uri, "models": [name], "media_kind": "document", "output": "both"}
        if version:
            body["model_versions"] = {name: version}
        headers = {"Content-Type": "application/json"}
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        data = json.dumps(body).encode()
        for attempt in range(2):
            try:
                with self._send(Request(self._base + "/v1/analyze", data=data, headers=headers)) as response:
                    return BatchJob.from_dict(json.load(response))
            except HTTPError as exc:
                if exc.code != 503:
                    raise
                if attempt or not idempotency_key or json.load(exc).get("error") == "not_open":
                    raise ServiceUnavailableError("Submission unavailable") from exc

    def download_output(self, job, *, artifact):
        if job.status != "completed" or artifact != PDF:
            raise VerificationError("Expected a completed job with redacted_pdf")
        digest = job.custody["outputs_sha256"].get(artifact)
        if not digest or digest == job.custody["input_sha256"]:
            raise VerificationError("Missing or invalid redacted_pdf digest")
        _verify_receipt(job.custody)
        with self._send(Request(job.artifacts["structured_urls"][artifact])) as response:
            data = response.read()
        if sha256_bytes(data) != digest:
            raise VerificationError("redacted_pdf failed SHA-256 verification")
        return data
