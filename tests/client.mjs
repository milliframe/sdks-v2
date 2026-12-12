import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

const previous = process.argv[2];
const source = previous ? pathToFileURL(resolve(previous, 'typescript/src') + '/') : new URL('../typescript/src/', import.meta.url);
if (previous) {
	// Resolve a source checkout that uses emitted .js paths in TypeScript imports.
	registerHooks({
		resolve(specifier, context, next) {
			if (context.parentURL?.startsWith(source.href) && specifier.startsWith('.')) {
				specifier = specifier.replace(/\.js$/, '.ts');
			}
			return next(specifier, context);
		}
	});
}
const sdk = await import(new URL('index.ts', source));
const baseUrl = 'https://example.invalid';
const fixture = name => JSON.parse(readFileSync(new URL(`../fixtures/${name}.json`, import.meta.url)));
const job = () => ({ ...fixture('job'), custody: fixture('accepted').event.custody });
const busy = () => Response.json({ error: 'busy' }, { status: 503 });

function client(fetch, runtime = 'cloud') {
	return new sdk.MilliframeClient({ baseUrl, fetch, runtime, apiKey: 'unused', maxRetries: 1, retryBackoffMs: 0 });
}

function analyze({ input, output, event }, name = 'redacted_pdf', copies = 1) {
	const parts = ['--part', 'Content-Disposition: form-data; name="event"',
		'Content-Type: application/json', '', JSON.stringify(event)];
	for (let i = 0; output !== null && i < copies; i++) {
		parts.push('--part', `Content-Disposition: form-data; name="${name}"; filename="result.pdf"`,
			'Content-Type: application/pdf', '', output);
	}
	const body = [...parts, '--part--', ''].join('\r\n');
	const send = async () => new Response(body, { headers: { 'Content-Type': 'multipart/form-data; boundary=part' } });
	return client(send, 'self_hosted').analyze({
		data: new TextEncoder().encode(input), filename: 'input.pdf', model: 'doc-redact', payload: true
	});
}

test('redacted document', async () => {
	const example = fixture('accepted');
	const { event, payload } = await analyze(example);
	assert.equal(event.ok, false);
	assert.equal(event.recommended_action, 'release_redacted_document');
	assert.equal(payload.name, 'redacted_pdf');
	assert.equal(new TextDecoder().decode(payload.bytes), example.output);
	assert.equal(payload.sha256, event.custody.outputs_sha256.redacted_pdf);
});

test('refusal', async () => {
	const { event, payload } = await analyze(fixture('refused'));
	assert.equal(event.ok, false);
	assert.equal(event.recommended_action, 'do_not_release');
	assert.equal(event.models['doc-redact'].verdict, 'refused');
	assert.equal(event.reason_codes[0].code, 'ENCRYPTED_DOCUMENT');
	assert.equal(payload, null);
});

test('wrong multipart name', async () => {
	await assert.rejects(analyze(fixture('accepted'), 'other'),
		err => err instanceof sdk.VerificationError && err.problems.includes('outputs_sha256.other is not bound'));
});

test('changed bytes', async () => {
	const example = fixture('accepted');
	example.output += '!';
	await assert.rejects(analyze(example),
		err => err instanceof sdk.VerificationError && /redacted_pdf. SHA-256 mismatch/.test(err.problems.join(' ')));
});

test('changed input', async () => {
	const example = fixture('accepted');
	example.input += '!';
	await assert.rejects(analyze(example),
		err => err instanceof sdk.VerificationError && /Input SHA-256 mismatch/.test(err.problems.join(' ')));
});

test('retry and named download', async () => {
	const calls = [];
	const pdf = fixture('accepted').output;
	const replies = [busy(), Response.json(job()), new Response(pdf)];
	const sdkClient = client(async (url, init) => {
		calls.push({ url, body: init.body, key: new Headers(init.headers).get('Idempotency-Key') });
		return replies.shift();
	});
	const result = await sdkClient.createJob({
		sourceUri: job().source_uri, model: 'doc-redact@2026.12.0', idempotencyKey: 'example-001'
	});
	const data = await sdkClient.downloadOutput(result, { artifact: 'redacted_pdf' });
	assert.equal(new TextDecoder().decode(data), pdf);
	assert.equal(calls.length, 3);
	assert.deepEqual(calls[0], calls[1]);
	assert.equal(calls[0].key, 'example-001');
	assert.equal(calls[0].url, baseUrl + '/v1/analyze');
	assert.equal(JSON.parse(calls[0].body).source_uri, job().source_uri);
	assert.deepEqual(JSON.parse(calls[0].body).model_versions, job().model_versions);
	assert.equal(calls[2].url, baseUrl + '/output.pdf');
});

test('no retry without key', async () => {
	let calls = 0;
	const sdkClient = client(async () => { calls++; return busy(); });
	await assert.rejects(sdkClient.createJob({ sourceUri: job().source_uri, model: 'doc-redact' }), sdk.ServiceUnavailableError);
	assert.equal(calls, 1);
});

test('no retry when closed', async () => {
	let calls = 0;
	const sdkClient = client(async () => {
		calls++;
		return Response.json({ error: 'not_open' }, { status: 503 });
	});
	await assert.rejects(sdkClient.createJob({
		sourceUri: job().source_uri, model: 'doc-redact', idempotencyKey: 'example-001'
	}), sdk.ServiceUnavailableError);
	assert.equal(calls, 1);
});

test('changed download', async () => {
	const sdkClient = client(async () => new Response('changed'));
	await assert.rejects(sdkClient.downloadOutput(job(), { artifact: 'redacted_pdf' }), /redacted_pdf.*failed SHA-256/);
});

if (!previous) {
	test('duplicate PDF', async () => {
		await assert.rejects(analyze(fixture('accepted'), 'redacted_pdf', 2), /Two parts are named .*redacted_pdf/);
	});

	test('inconsistent ok', async () => {
		for (const name of ['accepted', 'refused']) {
			const example = fixture(name);
			example.event.ok = true;
			const receipt = example.event.custody;
			receipt.outputs_sha256.result = await sdk.computeEventResultSha256(example.event);
			receipt.digest_sha256 = await sdk.computeCustodyDigest(receipt);
			await assert.rejects(analyze(example), /ok=false/);
		}
	});

	test('inconsistent state', async () => {
		for (const name of ['accepted', 'refused']) {
			const example = fixture(name);
			example.event.models['doc-redact'].state = name === 'accepted' ? 'refused' : 'analyzed';
			const receipt = example.event.custody;
			receipt.outputs_sha256.result = await sdk.computeEventResultSha256(example.event);
			receipt.digest_sha256 = await sdk.computeCustodyDigest(receipt);
			await assert.rejects(analyze(example), /Inconsistent/);
		}
	});

	test('input rebound as output', async () => {
		const data = job();
		data.custody.outputs_sha256.redacted_pdf = data.custody.input_sha256;
		data.custody.digest_sha256 = await sdk.computeCustodyDigest(data.custody);
		const sdkClient = client(async () => assert.fail('unexpected download'));
		await assert.rejects(sdkClient.downloadOutput(data, { artifact: 'redacted_pdf' }), /redacted_pdf/);
	});

	test('missing digest', async () => {
		const data = job();
		delete data.custody.outputs_sha256.redacted_pdf;
		const sdkClient = client(async () => assert.fail('unexpected download'));
		await assert.rejects(sdkClient.downloadOutput(data, { artifact: 'redacted_pdf' }), /redacted_pdf/);
	});

	test('refusal with bound output', async () => {
		const example = fixture('refused');
		example.output = 'unwanted';
		const receipt = example.event.custody;
		receipt.outputs_sha256.redacted_pdf = await sdk.sha256Bytes(new TextEncoder().encode(example.output));
		receipt.digest_sha256 = await sdk.computeCustodyDigest(receipt);
		await assert.rejects(analyze(example), /redacted_pdf/);
	});
}
