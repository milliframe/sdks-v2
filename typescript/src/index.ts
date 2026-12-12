/** Source-only v1 delivery example. Transport must be provided by the caller. */
import { formDataBoundary, readFormData, type FormPart } from './multipart.ts';

const PDF = 'redacted_pdf';
const MODEL = 'doc-redact';
const resultFields = ['fused_verdict', 'ok', 'recommended_action', 'reason_codes',
	'models', 'model_versions', 'unavailable_modalities'];
const receiptFields = ['input_sha256', 'output_sha256', 'outputs_sha256',
	'bundle_sha256s', 'pipeline_sha256s', 'params_sha256'];

export class MilliframeError extends Error {}
export class VerificationError extends MilliframeError {
	readonly problems: string[];
	constructor(problem: string) {
		super(problem);
		this.problems = [problem];
	}
}
export class ServiceUnavailableError extends MilliframeError {}

interface CustodyReceipt {
	input_sha256: string;
	digest_sha256: string;
	params_sha256: string;
	outputs_sha256: Record<string, string>;
}
interface InferenceEvent {
	custody: CustodyReceipt;
	models: Record<string, { state: string; verdict: string; output?: { sha256: string } | null }>;
	fused_verdict: string;
	recommended_action: string;
	reason_codes: { code: string }[];
	ok: boolean;
}
export interface BatchJob {
	status: string;
	job_id: string;
	custody: CustodyReceipt;
	artifacts: { structured_urls: Record<string, string> };
}
export interface Payload {
	name: string;
	bytes: Uint8Array;
	sha256: string;
}
export interface Analysis {
	event: InferenceEvent;
	payload: Payload | null;
}

export async function sha256Bytes(data: Uint8Array) {
	const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array(data)));
	return 'sha256:' + Array.from(hash, b => b.toString(16).padStart(2, '0')).join('');
}

function select(value: object, keys: string[]) {
	return Object.fromEntries(keys.map(key => [key, Reflect.get(value, key)]));
}

// The example messages use ASCII field names and safe integers only.
function digest(value: object) {
	const canonical = JSON.stringify(value, (_, item) => {
		if (typeof item === 'number' && !Number.isSafeInteger(item)) {
			throw new VerificationError('Expected safe integers');
		}
		return item && typeof item === 'object' && !Array.isArray(item)
			? select(item, Object.keys(item).sort()) : item;
	}, 2);
	return sha256Bytes(new TextEncoder().encode(canonical + '\n'));
}

export function computeCustodyDigest(receipt: CustodyReceipt) {
	return digest({ schema: 'milliframe.custody.v1', ...select(receipt, receiptFields) });
}

export function computeEventResultSha256(event: InferenceEvent) {
	return digest(select(event, resultFields));
}

async function verifyReceipt(receipt: CustodyReceipt) {
	const params = { models: [MODEL], model_options: { [MODEL]: {} }, output: 'both', mode: 'enforce' };
	if (receipt.params_sha256 !== await digest(params) || receipt.digest_sha256 !== await computeCustodyDigest(receipt)) {
		throw new VerificationError('Request or receipt digest mismatch');
	}
}

async function decode(parts: FormPart[], source: Uint8Array): Promise<Analysis> {
	const eventPart = parts.find(part => part.name === 'event');
	if (!eventPart) throw new VerificationError('Missing event');
	const event: InferenceEvent = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(eventPart.bytes));
	const receipt = event.custody;
	const outputs = receipt.outputs_sha256;
	await verifyReceipt(receipt);
	if (receipt.input_sha256 !== await sha256Bytes(source)) throw new VerificationError('Input SHA-256 mismatch');
	if (outputs.result !== await computeEventResultSha256(event)) throw new VerificationError('Result SHA-256 mismatch');
	for (const part of parts) {
		if (part !== eventPart && part.name !== PDF) {
			throw new VerificationError(`outputs_sha256.${part.name} is not bound`);
		}
	}

	const part = parts.find(p => p.name === PDF);
	const answer = event.models[MODEL];
	const action = event.recommended_action;
	if (event.ok !== false) throw new VerificationError('Expected ok=false for a flagged or blocked document');
	if (answer.state === 'refused' && answer.verdict === 'refused' && action === 'do_not_release' && event.fused_verdict === 'block') {
		if (part || Object.keys(outputs).length !== 1 || answer.output != null) {
			throw new VerificationError('Refusal cannot include redacted_pdf');
		}
		return { event, payload: null };
	}
	if (answer.state !== 'analyzed' || answer.verdict !== 'redacted' || action !== 'release_redacted_document' || event.fused_verdict !== 'flag_segment') {
		throw new VerificationError('Inconsistent redaction state, verdict or action');
	}
	if (!part || Object.keys(outputs).length !== 2) throw new VerificationError('Missing redacted_pdf or invalid output names');
	const sha256 = await sha256Bytes(part.bytes);
	if (outputs[PDF] !== sha256 || answer.output?.sha256 !== sha256 || receipt.input_sha256 === sha256) {
		throw new VerificationError("Output 'redacted_pdf' SHA-256 mismatch or unchanged input");
	}
	return { event, payload: { name: PDF, bytes: part.bytes, sha256 } };
}

export class MilliframeClient {
	private readonly send: typeof fetch;
	private readonly base: string;

	constructor(options: { fetch: typeof fetch; baseUrl: string }) {
		this.send = options.fetch;
		this.base = options.baseUrl.replace(/\/$/, '');
	}

	async analyze(options: { data: Uint8Array; filename: string; model: string; payload: true }): Promise<Analysis> {
		if (options.model !== MODEL || !options.payload) throw new Error('Expected doc-redact with payload');
		const input = new Uint8Array(options.data);
		const response = await this.send(this.base + '/v1/analyze?models=doc-redact', {
			method: 'POST', body: input, headers: { 'Content-Type': 'application/pdf', Accept: 'multipart/form-data' }
		});
		const boundary = formDataBoundary(response.headers.get('content-type'));
		if (!response.ok || !boundary) throw new VerificationError('Expected multipart response');
		return decode(readFormData(new Uint8Array(await response.arrayBuffer()), boundary), input);
	}

	async createJob(options: { sourceUri: string; model: string; idempotencyKey?: string }): Promise<BatchJob> {
		const [model, version] = options.model.split('@');
		if (model !== MODEL) throw new Error('Expected doc-redact');
		const body = JSON.stringify({
			source_uri: options.sourceUri, models: [model], media_kind: 'document', output: 'both',
			...(version ? { model_versions: { [model]: version } } : {})
		});
		const headers = new Headers({ 'Content-Type': 'application/json' });
		if (options.idempotencyKey) headers.set('Idempotency-Key', options.idempotencyKey);
		for (let attempt = 0; ; attempt++) {
			const response = await this.send(this.base + '/v1/analyze', { method: 'POST', body, headers });
			if (response.ok) return response.json();
			if (response.status !== 503) throw new MilliframeError('Submission failed');
			if (attempt || !options.idempotencyKey || (await response.json()).error === 'not_open') {
				throw new ServiceUnavailableError('Submission unavailable');
			}
		}
	}

	async downloadOutput(job: BatchJob, options: { artifact: string }) {
		if (job.status !== 'completed' || options.artifact !== PDF) {
			throw new VerificationError('Expected a completed job with redacted_pdf');
		}
		const expected = job.custody.outputs_sha256[PDF];
		if (!expected || expected === job.custody.input_sha256) throw new VerificationError('Missing or invalid redacted_pdf digest');
		await verifyReceipt(job.custody);
		const response = await this.send(job.artifacts.structured_urls[PDF], { method: 'GET' });
		const data = new Uint8Array(await response.arrayBuffer());
		if (!response.ok || await sha256Bytes(data) !== expected) {
			throw new VerificationError('redacted_pdf failed SHA-256 verification');
		}
		return data;
	}
}
