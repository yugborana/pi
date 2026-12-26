// Resolves configured values (`headers` and `oauth.clientSecret`) from this Pi's `mcp.json` on the server, mirroring
// `providers/provider-request.ts`: `!command` runs per use via `runValueCommand` (nothing cached), `$NAME`/`${NAME}`
// reads from `McpVariables` (the login shell's environment). Plain headers are passed directly to
// `StreamableHttpTransport`; dynamic headers go through `valueFetch`, which resolves them per request (reusing the last
// resolved values on `DELETE` during shutdown so closing never spawns a shell command). Failures never quote a command,
// header value, or secret.

import type { Context, MessageData, Problem, Reference } from "@earendil-works/pi-roam/v1";
import type { createMcpAuthProvider } from "@earendil-works/pi-roam/v1/server";
import { type ProgramTexts, runConfigCommand } from "@earendil-works/pi-roam/v1/server/shell-env";
import { isReference, parseConfigValue, resolveTemplate, variablesOf } from "@earendil-works/pi-roam/v1/shell-env";
import type { McpVariables } from "./mcp-variables.ts";
import { messages } from "./messages.ts";
import type { McpFileOAuth } from "./pi-file-config.ts";

/** OAuth client settings accepted by pi-mcp's `createMcpAuthProvider` and `startMcpSignIn`. */
export type ResolvedMcpOAuthSettings = ReturnType<Parameters<typeof createMcpAuthProvider>[0]["settings"]>;

/** What value resolution needs from `McpVariables` (keeps unit tests free of casts). */
export type VariablesReader = Pick<Reference<typeof McpVariables>, "read">;

/** The command runner's value-free failure texts for `mcp.json`. */
const COMMAND_TEXTS: ProgramTexts = {
	start: "mcp: a value command could not start",
	long: "mcp: a value command took too long",
	much: "mcp: a value command printed too much",
	stopped: "mcp: a value command was stopped",
};

/** Why a configured header or `oauth.clientSecret` failed to resolve (value-free). */
export type ValueProblem =
	| {
			readonly where: "header";
			readonly header: string;
			readonly kind: "failed" | "missing" | "stopped";
			readonly variables: readonly string[];
	  }
	| {
			readonly where: "oauth";
			readonly kind: "failed" | "missing" | "stopped";
			readonly variables: readonly string[];
	  };

/** One resolved configured value, or why it failed. */
type ValueOutcome =
	| { readonly kind: "value"; readonly value: string }
	| {
			readonly kind: "problem";
			readonly kindOf: "failed" | "missing" | "stopped";
			readonly variables: readonly string[];
	  };

/** Error thrown from `valueFetch` when a dynamic header fails to resolve (value-free). */
export class HeaderResolutionError extends Error {
	readonly problem: Problem;

	constructor(valueProblem: ValueProblem) {
		const message = valueProblemMessage(valueProblem);
		super(`mcp: header resolution failed (${valueProblem.kind})`);
		this.name = "HeaderResolutionError";
		this.problem = { message, details: "" };
	}
}

/** Error thrown when `oauth.clientSecret` fails to resolve during refresh or sign-in (value-free). */
export class OAuthSettingsError extends Error {
	readonly problem: Problem;

	constructor(valueProblem: ValueProblem) {
		const message = valueProblemMessage(valueProblem);
		super(`mcp: oauth.clientSecret resolution failed (${valueProblem.kind})`);
		this.name = "OAuthSettingsError";
		this.problem = { message, details: "" };
	}
}

/** How long a single configured-value resolution may wait. */
export const RESOLVE_TIMEOUT_MS = 15_000;

/** The user-facing value-free message for `problem`. */
export function valueProblemMessage(problem: ValueProblem): MessageData {
	const names = problem.variables.join(", ");
	if (problem.where === "header") {
		switch (problem.kind) {
			case "failed":
				return messages.message("headerFailed", problem.header);
			case "missing":
				return messages.message("headerMissing", problem.header, names);
			case "stopped":
				return messages.message("headerStopped", problem.header, names);
		}
	}
	switch (problem.kind) {
		case "failed":
			return messages.message("oauthFailed");
		case "missing":
			return messages.message("oauthMissing", names);
		case "stopped":
			return messages.message("oauthStopped", names);
	}
}

/** Splits `headers` into plain literal headers (escapes unescaped) and dynamic (`$NAME`/`!command`) entries. */
export function splitHeaders(headers: Readonly<Record<string, string>>): {
	readonly plain: Record<string, string>;
	readonly dynamic: readonly (readonly [string, string])[];
} {
	const plain: Record<string, string> = {};
	const dynamic: [string, string][] = [];
	for (const [name, value] of Object.entries(headers)) {
		const ref = parseConfigValue(value);
		if (ref.kind === "template" && variablesOf(ref).length === 0) {
			const resolved = resolveTemplate(ref.parts, () => undefined);
			plain[name] = resolved.kind === "value" ? resolved.value : value;
		} else {
			dynamic.push([name, value]);
		}
	}
	return { plain, dynamic };
}

/** Resolves configured value `text` once: its `!command` run, or its `$NAME` variables read from `variables`. */
export async function resolveValue(
	text: string,
	variables: VariablesReader,
	signal: AbortSignal,
	context: Context,
): Promise<ValueOutcome> {
	const ref = parseConfigValue(text);
	if (ref.kind === "command") {
		const run = await runConfigCommand(ref.command, COMMAND_TEXTS, signal);
		switch (run.kind) {
			case "value":
				return { kind: "value", value: run.value };
			case "failed":
				return { kind: "problem", kindOf: "failed", variables: [] };
			case "stopped":
				throw signal.reason;
		}
	}
	const names = variablesOf(ref);
	if (names.length === 0) {
		const resolved = resolveTemplate(ref.parts, () => undefined);
		return resolved.kind === "value"
			? { kind: "value", value: resolved.value }
			: { kind: "problem", kindOf: "missing", variables: resolved.names };
	}
	const read = await variables.read({ names }, context);
	if (read.stopped.length > 0) return { kind: "problem", kindOf: "stopped", variables: read.stopped };
	const resolved = resolveTemplate(ref.parts, (name) =>
		Object.hasOwn(read.values, name) ? read.values[name] : undefined,
	);
	return resolved.kind === "value"
		? { kind: "value", value: resolved.value }
		: { kind: "problem", kindOf: "missing", variables: resolved.names };
}

/** Resolves `dynamic` header entries into a plain header map, or returns the first value-free problem. */
export async function resolveDynamicHeaders(
	dynamic: readonly (readonly [string, string])[],
	variables: VariablesReader,
	signal: AbortSignal,
	context: Context,
): Promise<
	| { readonly kind: "headers"; readonly headers: Record<string, string> }
	| { readonly kind: "problem"; readonly problem: ValueProblem }
> {
	const headers: Record<string, string> = {};
	for (const [name, raw] of dynamic) {
		const outcome = await resolveValue(raw, variables, signal, context);
		if (outcome.kind === "problem") {
			return {
				kind: "problem",
				problem: { where: "header", header: name, kind: outcome.kindOf, variables: outcome.variables },
			};
		}
		if (/[\r\n\0]/.test(outcome.value)) {
			return {
				kind: "problem",
				problem: { where: "header", header: name, kind: "failed", variables: [] },
			};
		}
		headers[name] = outcome.value;
	}
	return { kind: "headers", headers };
}

/** Converts `oauth` from `mcp.json` into `McpOAuthSettings`, resolving `clientSecret` if present. */
export async function resolveOAuthSettings(
	oauth: McpFileOAuth | undefined,
	variables: VariablesReader,
	signal: AbortSignal,
	context: Context,
): Promise<
	| { readonly kind: "settings"; readonly settings: ResolvedMcpOAuthSettings }
	| { readonly kind: "problem"; readonly problem: ValueProblem }
> {
	if (oauth === undefined) return { kind: "settings", settings: {} };
	let clientSecret = oauth.clientSecret;
	if (clientSecret !== undefined && isReference(clientSecret)) {
		const outcome = await resolveValue(clientSecret, variables, signal, context);
		if (outcome.kind === "problem") {
			return {
				kind: "problem",
				problem: { where: "oauth", kind: outcome.kindOf, variables: outcome.variables },
			};
		}
		clientSecret = outcome.value;
	}
	return { kind: "settings", settings: toOAuthSettings(oauth, clientSecret) };
}

/** Converts `oauth` into `McpOAuthSettings` without resolving a reference `clientSecret` (plain values unescaped). */
export function plainOAuthSettings(oauth: McpFileOAuth | undefined): ResolvedMcpOAuthSettings {
	if (oauth === undefined) return {};
	let clientSecret: string | undefined;
	if (oauth.clientSecret !== undefined && !isReference(oauth.clientSecret)) {
		const ref = parseConfigValue(oauth.clientSecret);
		const resolved = ref.kind === "template" ? resolveTemplate(ref.parts, () => undefined) : undefined;
		clientSecret = resolved?.kind === "value" ? resolved.value : oauth.clientSecret;
	}
	return toOAuthSettings(oauth, clientSecret);
}

/** Copies `oauth` fields and resolved `clientSecret` into pi-mcp's settings shape. */
function toOAuthSettings(oauth: McpFileOAuth, clientSecret: string | undefined): ResolvedMcpOAuthSettings {
	return {
		...(oauth.clientId === undefined ? {} : { clientId: oauth.clientId }),
		...(clientSecret === undefined ? {} : { clientSecret }),
		...(oauth.callbackPort === undefined ? {} : { callbackPort: oauth.callbackPort }),
		...(oauth.callbackUrl === undefined ? {} : { callbackUrl: oauth.callbackUrl }),
		...(oauth.scope === undefined ? {} : { scope: oauth.scope }),
		...(oauth.clientName === undefined ? {} : { clientName: oauth.clientName }),
		...(oauth.clientRegistration === undefined ? {} : { clientRegistration: oauth.clientRegistration }),
		...(oauth.authServerMetadataUrl === undefined
			? {}
			: { authServerMetadataUrl: new URL(oauth.authServerMetadataUrl) }),
	};
}

/**
 * Wraps `baseFetch` so every request resolves `dynamic` headers freshly (reusing the last resolved values on `DELETE`
 * during session close so shutting down never spawns a shell command).
 */
export function valueFetch(
	baseFetch: typeof fetch,
	dynamic: readonly (readonly [string, string])[],
	variables: VariablesReader,
	context: Context,
): typeof fetch {
	let lastResolved: Record<string, string> | undefined;
	return async (input, init) => {
		let resolved: Record<string, string> | undefined;
		if (init?.method === "DELETE") {
			resolved = lastResolved;
		} else {
			const timeout = AbortSignal.timeout(RESOLVE_TIMEOUT_MS);
			const combined = [init?.signal, context.abortSignal, timeout].filter(
				(s): s is AbortSignal => s !== undefined && s !== null,
			);
			const signal = AbortSignal.any(combined);
			const outcome = await resolveDynamicHeaders(dynamic, variables, signal, context);
			if (outcome.kind === "problem") throw new HeaderResolutionError(outcome.problem);
			resolved = outcome.headers;
			lastResolved = resolved;
		}
		if (resolved === undefined) return baseFetch(input, init);
		const headers = new Headers(init?.headers);
		for (const [name, value] of Object.entries(resolved)) headers.set(name, value);
		return baseFetch(input, { ...init, headers });
	};
}
