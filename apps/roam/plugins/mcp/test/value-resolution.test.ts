// Unit tests for `value-resolution.ts` and `pi-file-settings.ts` pure helpers: splitting plain/escaped vs dynamic
// headers, resolving `$NAME` and `!command` values (value-free failures, CR/LF/NUL rejection, DELETE reuse on close),
// `oauthBindingDigest`, and `piFileSettingsOf` (pending, ready, unchanged cache, invalid-edit preservation, stdio drop).

import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import {
	BACKGROUND_CONTEXT as context,
	type Reference,
	type ThingId,
	type WorkspaceId,
} from "@earendil-works/pi-roam/v1";
import { keyedThingId } from "@earendil-works/pi-roam/v1/server";
import { McpServerKind } from "../contract.ts";
import type { McpVariables } from "../mcp-variables.ts";
import { oauthBindingDigest, piFileSettingsOf } from "../pi-file-settings.ts";
import {
	HeaderResolutionError,
	plainOAuthSettings,
	resolveDynamicHeaders,
	resolveOAuthSettings,
	splitHeaders,
	valueFetch,
} from "../value-resolution.ts";

/** Fake `McpVariables` reference returning the given map of present/missing/stopped names. */
function fakeVariables(reply: {
	readonly values?: Record<string, string>;
	readonly missing?: string[];
	readonly stopped?: string[];
}): Reference<typeof McpVariables> {
	return {
		read: async () => ({
			values: reply.values ?? {},
			missing: reply.missing ?? [],
			stopped: reply.stopped ?? [],
		}),
	} as unknown as Reference<typeof McpVariables>;
}

describe("value resolution helpers", () => {
	let folder: string;

	beforeEach(async () => {
		folder = await mkdtemp(join(tmpdir(), "pi-roam-mcp-values-"));
	});

	afterEach(async () => {
		await rm(folder, { recursive: true, force: true });
	});

	it("splits plain headers (unescaping $$ and $!) from dynamic $NAME and !command entries", () => {
		const split = splitHeaders({
			"X-Tools": "search",
			"X-Dollar": "$$price",
			"X-Bang": "$!literal",
			Authorization: "!echo Bearer tok",
			"X-Env": "Bearer $TOK",
		});
		assert.deepEqual(split.plain, {
			"X-Tools": "search",
			"X-Dollar": "$price",
			"X-Bang": "!literal",
		});
		assert.deepEqual(split.dynamic, [
			["Authorization", "!echo Bearer tok"],
			["X-Env", "Bearer $TOK"],
		]);
		assert.equal(plainOAuthSettings({ clientId: "c", clientSecret: "$!not-a-cmd" }).clientSecret, "!not-a-cmd");
		assert.equal(plainOAuthSettings({ clientId: "c", clientSecret: "!cat secret" }).clientSecret, undefined);
	});

	it("resolves $NAME and !command headers and reports missing/stopped/failed without leaking values", async () => {
		const signal = new AbortController().signal;
		const tokenFile = join(folder, "tok.txt");
		await writeFile(tokenFile, "Bearer from-cmd");
		const command = process.platform === "win32" ? `!type "${tokenFile}"` : `!cat '${tokenFile}'`;

		const ok = await resolveDynamicHeaders(
			[
				["Authorization", command],
				["X-Env", "Key $API_KEY"],
			],
			fakeVariables({ values: { API_KEY: "env-val" } }),
			signal,
			context,
		);
		assert.deepEqual(ok, {
			kind: "headers",
			headers: { Authorization: "Bearer from-cmd", "X-Env": "Key env-val" },
		});

		const missing = await resolveDynamicHeaders(
			[["X-Env", "Key $MISSING_KEY"]],
			fakeVariables({ missing: ["MISSING_KEY"] }),
			signal,
			context,
		);
		assert.deepEqual(missing, {
			kind: "problem",
			problem: { where: "header", header: "X-Env", kind: "missing", variables: ["MISSING_KEY"] },
		});

		const stopped = await resolveDynamicHeaders(
			[["X-Env", "Key $STOPPED_KEY"]],
			fakeVariables({ stopped: ["STOPPED_KEY"] }),
			signal,
			context,
		);
		assert.deepEqual(stopped, {
			kind: "problem",
			problem: { where: "header", header: "X-Env", kind: "stopped", variables: ["STOPPED_KEY"] },
		});

		const badCmd =
			process.platform === "win32" ? "!echo m4rk-secret 1>&2 & exit /b 2" : "!echo m4rk-secret >&2; exit 2";
		const failed = await resolveDynamicHeaders([["Authorization", badCmd]], fakeVariables({}), signal, context);
		assert.deepEqual(failed, {
			kind: "problem",
			problem: { where: "header", header: "Authorization", kind: "failed", variables: [] },
		});
		assert.doesNotMatch(JSON.stringify(failed), /m4rk-secret/);
	});

	it("rejects resolved header values containing line breaks", async () => {
		const signal = new AbortController().signal;
		const bad = await resolveDynamicHeaders(
			[["X-Bad", "ok-$VAL"]],
			fakeVariables({ values: { VAL: "a\nb" } }),
			signal,
			context,
		);
		assert.deepEqual(bad, {
			kind: "problem",
			problem: { where: "header", header: "X-Bad", kind: "failed", variables: [] },
		});
	});

	it("resolves oauth.clientSecret references and preserves URL/client fields", async () => {
		const signal = new AbortController().signal;
		const got = await resolveOAuthSettings(
			{
				clientId: "slack-1",
				clientSecret: "$SLACK_SECRET",
				callbackUrl: "http://localhost:3118/callback",
				authServerMetadataUrl: "https://slack.example/.well-known/oauth-authorization-server",
			},
			fakeVariables({ values: { SLACK_SECRET: "sec-1" } }),
			signal,
			context,
		);
		assert.equal(got.kind, "settings");
		if (got.kind === "settings") {
			assert.equal(got.settings.clientId, "slack-1");
			assert.equal(got.settings.clientSecret, "sec-1");
			assert.equal(got.settings.callbackUrl, "http://localhost:3118/callback");
			assert.equal(
				got.settings.authServerMetadataUrl?.href,
				"https://slack.example/.well-known/oauth-authorization-server",
			);
		}
	});

	it("valueFetch resolves fresh per request, reuses last value on DELETE, and throws HeaderResolutionError on failure", async () => {
		const seen: Array<{ method: string; auth: string | null }> = [];
		const baseFetch: typeof fetch = async (_input, init) => {
			seen.push({
				method: init?.method ?? "GET",
				auth: new Headers(init?.headers).get("authorization"),
			});
			return new Response("ok");
		};
		const tokenFile = join(folder, "rotating.txt");
		await writeFile(tokenFile, "Bearer one");
		const command = process.platform === "win32" ? `!type ${tokenFile}` : `!cat '${tokenFile}'`;
		const wrapped = valueFetch(baseFetch, [["Authorization", command]], fakeVariables({}), context);

		await wrapped("https://example.com/mcp", { method: "POST" });
		await writeFile(tokenFile, "Bearer two");
		await wrapped("https://example.com/mcp", { method: "POST" });
		await writeFile(tokenFile, "Bearer should-not-run");
		await wrapped("https://example.com/mcp", { method: "DELETE" });

		assert.deepEqual(seen, [
			{ method: "POST", auth: "Bearer one" },
			{ method: "POST", auth: "Bearer two" },
			{ method: "DELETE", auth: "Bearer two" },
		]);

		const failing = valueFetch(
			baseFetch,
			[["Authorization", "Bearer $MISSING"]],
			fakeVariables({ missing: ["MISSING"] }),
			context,
		);
		await assert.rejects(failing("https://example.com/mcp", { method: "POST" }), HeaderResolutionError);
	});
});

describe("pi-file-settings helpers", () => {
	const pi = "ws-pi" as WorkspaceId;
	const thing = keyedThingId(pi, { kind: "keyed", thingKind: McpServerKind.name, key: "slack" }) as ThingId;

	it("computes oauthBindingDigest only from clientId, clientSecret, and authServerMetadataUrl", () => {
		assert.equal(oauthBindingDigest(undefined), "");
		assert.equal(oauthBindingDigest({ scope: "read", callbackUrl: "http://localhost:3118/callback" }), "");
		const base = oauthBindingDigest({ clientId: "c1", clientSecret: "s1" });
		assert.notEqual(base, "");
		assert.equal(
			base,
			oauthBindingDigest({ clientId: "c1", clientSecret: "s1", callbackUrl: "http://localhost:9999/callback" }),
		);
		assert.notEqual(base, oauthBindingDigest({ clientId: "c2", clientSecret: "s1" }));
		assert.notEqual(base, oauthBindingDigest({ clientId: "c1", clientSecret: "s2" }));
		assert.notEqual(
			base,
			oauthBindingDigest({ clientId: "c1", clientSecret: "s1", authServerMetadataUrl: "https://a.example/m" }),
		);
	});

	it("returns pending before settle, ready once settled, reuses equal state, preserves last on invalid edit, and clears on stdio", () => {
		const declaration = {
			keeper: "pi.mcp",
			file: "mcp.json",
			kind: McpServerKind.name,
			key: "slack",
			layer: "pi" as const,
			generation: 1,
		} as const;
		const stateWith = (entry: unknown, generation = 1) => ({
			name: "mcp.json",
			generation,
			layers: {
				admin: { kind: "absent" as const },
				pi: { kind: "read" as const, value: { mcpServers: { slack: entry } }, sources: [] },
			},
			problems: [],
		});

		const pending = piFileSettingsOf(
			thing,
			pi,
			{ now: stateWith({ url: "https://slack.example/mcp" }) as never, settled: [], declarations: [] },
			undefined,
		);
		assert.deepEqual(pending, { kind: "pending" });

		const first = piFileSettingsOf(
			thing,
			pi,
			{
				now: stateWith({
					url: "https://slack.example/mcp",
					oauth: { clientId: "c1", callbackUrl: "http://localhost:3118/callback" },
				}) as never,
				settled: [thing],
				declarations: [declaration as never],
			},
			undefined,
		);
		assert.equal(first.kind, "ready");
		if (first.kind !== "ready") return;

		const same = piFileSettingsOf(
			thing,
			pi,
			{
				now: stateWith(
					{
						url: "https://slack.example/mcp",
						oauth: { clientId: "c1", callbackUrl: "http://localhost:3118/callback" },
					},
					2,
				) as never,
				settled: [thing],
				declarations: [declaration as never],
			},
			first,
		);
		assert.equal(same, first);

		const invalidPreserved = piFileSettingsOf(
			thing,
			pi,
			{
				now: stateWith({ url: "https://slack.example/mcp", headers: { "Bad Name": "x" } }, 3) as never,
				settled: [thing],
				declarations: [declaration as never],
			},
			first,
		);
		assert.equal(invalidPreserved, first);

		const stdioDropped = piFileSettingsOf(
			thing,
			pi,
			{
				now: stateWith({ command: "node" }, 4) as never,
				settled: [thing],
				declarations: [declaration as never],
			},
			first,
		);
		assert.deepEqual(stdioDropped, { kind: "none" });
	});
});
