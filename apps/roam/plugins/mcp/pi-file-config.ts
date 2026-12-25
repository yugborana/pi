// Checks the entries of this Pi's `mcp.json` (`server/<name>/mcp.json`) and its administrator's, which the server keeps
// as MCP server things (`pi-file.ts`): pi's format, each entry a raw subtree checked here one by one, so one bad entry
// keeps the rest. An entry off (`"enabled": false`) is off whatever else it holds. HTTP entries may carry `headers`
// and `oauth`, read live from the file (`pi-file-settings.ts`) and never placed in the kind's contract or store;
// header values and `oauth.clientSecret` use pi's configured-value grammar (`"$NAME"`, `"${NAME}"`, `"!command"`).
// In the administrator's layer (`/etc/pi/mcp.json`, readable by any user on the machine), `oauth.clientSecret` and
// sensitive authentication headers (`Authorization`, `Proxy-Authorization`, `Cookie`) must be references, never
// literals. Refused: `auth`, `env`, `headers`/`oauth` on stdio, credentials in an address, variables in non-value
// fields (Pi expands none there), a stdio folder that isn't a full path. `timeout` and `protocol` are kept, reported
// as not applied. Reasons never quote a value (`file-entries.ts`). Pure: placement on This device is `pi-file.ts`'s.

import { checkValue, isFullPath, type JsonValue } from "@earendil-works/pi-roam/v1";
import { validateMcpServerConfig } from "@earendil-works/pi-roam/v1/server";
import { isReference } from "./config-value.ts";
import { McpServerInput } from "./contract.ts";
import { ADDRESS_CREDENTIALS, carriesCredentials, hasVariable, isObject, UNEXPANDED } from "./file-entries.ts";
import { listsPiRedirectUrl } from "./own.ts";

/** Which layer of this Pi's `mcp.json` an entry came from. */
export type PiFileLayer = "admin" | "pi";

/** Pre-registered or customized OAuth client settings of an HTTP entry in this Pi's `mcp.json`. */
export type McpFileOAuth = {
	readonly clientId?: string;
	readonly clientSecret?: string;
	readonly callbackPort?: number;
	readonly callbackUrl?: string;
	readonly scope?: string;
	readonly clientName?: string;
	readonly clientRegistration?: "auto" | "dcr" | "cimd";
	readonly authServerMetadataUrl?: string;
};

/** HTTP-only settings of an entry in this Pi's `mcp.json`: never stored in `McpStore` or exposed on the wire. */
export type McpFileHttpSettings = {
	readonly headers: Readonly<Record<string, string>>;
	readonly oauth?: McpFileOAuth;
};

/** What this Pi's (or its administrator's) `mcp.json` says of one server, checked (see the file's head). */
export type PiFileEntry =
	/** A server to keep: its make's input (a stdio folder as typed), HTTP settings, and fields not applied. */
	| {
			readonly kind: "server";
			readonly input: McpServerInput;
			readonly httpSettings: McpFileHttpSettings | undefined;
			readonly notApplied: readonly ("timeout" | "protocol")[];
	  }
	/** Off in the file. */
	| { readonly kind: "disabled" }
	/** Refused: why, value-free. */
	| { readonly kind: "refused"; readonly reason: string };

/** Why a field the server kind has no place for is refused. */
const UNSUPPORTED = "auth and environment variables aren't supported in this Pi's mcp.json yet";

/** Why HTTP-only fields are refused on a stdio entry. */
const HTTP_ONLY = "only applies to HTTP servers";

/** Fields refused on every entry, and why. */
const REFUSED_FIELDS: readonly (readonly [string, string])[] = [
	["auth", UNSUPPORTED],
	["env", UNSUPPORTED],
	["runOn", "a server of this Pi's mcp.json runs on This device"],
	["shared", "a server of this Pi's mcp.json is the Pi's: every session uses it"],
];

/** Headers that carry credentials: refused as literals in the administrator's `mcp.json`. */
const SENSITIVE_HEADERS = new Set(["authorization", "proxy-authorization", "cookie"]);

/** RFC 9110 HTTP header field-name token. */
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/** Control characters that cannot appear in an HTTP header value (or raw configured value). */
const HEADER_CONTROL = /[\r\n\0]/;

/** The longest name a kept server's key takes (`Things.make`'s bound). */
const KEY_MAX = 200;

/** Validation options matching pi's Client ID Metadata Documents. */
const VALIDATE_OPTIONS = {
	checkMetadataDocumentCallback: (callbackUrl: string | undefined) =>
		callbackUrl === undefined || listsPiRedirectUrl(callbackUrl)
			? undefined
			: 'oauth.clientRegistration "cimd" requires oauth.callbackUrl on localhost or 127.0.0.1 with path /callback',
};

/** Each server of a layer's `mcpServers` (`servers`, raw by name) checked (see the file's head), by name. */
export function layerEntriesOf(
	servers: Readonly<Record<string, JsonValue>>,
	layer: PiFileLayer = "pi",
): ReadonlyMap<string, PiFileEntry> {
	const entries = new Map<string, PiFileEntry>();
	for (const [name, raw] of Object.entries(servers)) entries.set(name, entryOf(name, raw, layer));
	return entries;
}

/** Server `name`'s entry `raw` checked at `layer`. */
export function piFileEntryOf(name: string, raw: JsonValue, layer: PiFileLayer = "pi"): PiFileEntry {
	return entryOf(name, raw, layer);
}

/** Whether `headers` sets an `Authorization` header (case-insensitive): OAuth is then skipped. */
export function hasAuthHeader(headers: Readonly<Record<string, string>>): boolean {
	return Object.keys(headers).some((name) => name.toLowerCase() === "authorization");
}

/** Whether `oauth` requires a loopback redirect URI (never Roam's HTTPS return route). */
export function requiresLoopbackOAuth(oauth: McpFileOAuth | undefined): boolean {
	return (
		oauth !== undefined &&
		(oauth.callbackUrl !== undefined ||
			oauth.callbackPort !== undefined ||
			oauth.clientId !== undefined ||
			oauth.clientRegistration === "cimd")
	);
}

/** Whether `a` and `b` hold the same HTTP settings, field by field. */
export function sameHttpSettings(a: McpFileHttpSettings | undefined, b: McpFileHttpSettings | undefined): boolean {
	if (a === undefined || b === undefined) return a === b;
	return sameRecord(a.headers, b.headers) && sameOAuth(a.oauth, b.oauth);
}

/** Server `name`'s entry `raw` checked at `layer`. */
function entryOf(name: string, raw: JsonValue, layer: PiFileLayer): PiFileEntry {
	const refused = (reason: string): PiFileEntry => ({ kind: "refused", reason });
	if (!isObject(raw)) return refused("an entry must be an object");
	// A valid off never leaves a connection running because of a field the kind can't hold.
	if (raw.enabled === false) return { kind: "disabled" };
	if (raw.enabled !== undefined && raw.enabled !== true) return refused("enabled must be true or false");
	// The name is the kept server's key: bounded as every thing's key is.
	if (name.length > KEY_MAX) return refused(`a server's name is at most ${KEY_MAX} characters`);
	for (const [field, why] of REFUSED_FIELDS)
		if (raw[field] !== undefined) return refused(`"${field}" is refused: ${why}`);
	const result = validateMcpServerConfig(name, raw, VALIDATE_OPTIONS);
	if (result.kind === "invalid") return refused(result.error);
	if (result.kind === "stdio") {
		if (raw.headers !== undefined) return refused(`"headers" is refused: ${HTTP_ONLY}`);
		if (raw.oauth !== undefined) return refused(`"oauth" is refused: ${HTTP_ONLY}`);
	}
	const transport = transportOf(result);
	if (transport.kind === "refused") return refused(transport.reason);
	const httpSettings = result.kind === "http" ? httpSettingsOf(result.config, layer) : undefined;
	if (httpSettings?.kind === "refused") return refused(httpSettings.reason);
	const input: McpServerInput = { transport: transport.transport };
	const failed = checkValue(McpServerInput, input);
	if (failed !== undefined) return refused(`not a server this Pi can keep (${failed})`);
	const notApplied = (["timeout", "protocol"] as const).filter((field) => raw[field] !== undefined);
	return {
		kind: "server",
		input,
		httpSettings: httpSettings?.settings,
		notApplied,
	};
}

/** A transport as a make takes it, or why an entry is refused. */
type Checked =
	| { readonly kind: "transport"; readonly transport: McpServerInput["transport"] }
	| { readonly kind: "refused"; readonly reason: string };

/** The transport of an entry pi-mcp checked: its address, or its program with a folder that is a full path. */
function transportOf(result: Exclude<ReturnType<typeof validateMcpServerConfig>, { kind: "invalid" }>): Checked {
	if (result.kind === "http") {
		const { url } = result.config;
		if (hasVariable(url)) return { kind: "refused", reason: `${UNEXPANDED} (in the address)` };
		if (carriesCredentials(url))
			return { kind: "refused", reason: `${ADDRESS_CREDENTIALS}: sign in in the app instead` };
		return { kind: "transport", transport: { kind: "http", url } };
	}
	const { command, args = [], cwd } = result.config;
	for (const word of [command, ...args, ...(cwd === undefined ? [] : [cwd])])
		if (hasVariable(word))
			return { kind: "refused", reason: `${UNEXPANDED} (in the command, its arguments or its folder)` };
	if (cwd !== undefined && !isFullPath(cwd))
		return { kind: "refused", reason: "cwd must be a full path: the server has no folder to resolve it against" };
	return {
		kind: "transport",
		transport: { kind: "stdio", command, args, ...(cwd === undefined ? {} : { folder: cwd }) },
	};
}

/** Checked HTTP-only settings (`headers` and `oauth`), or why they are refused (value-free). */
type CheckedHttp =
	| { readonly kind: "ok"; readonly settings: McpFileHttpSettings }
	| { readonly kind: "refused"; readonly reason: string };

/** Checks `headers` and `oauth` of an HTTP entry at `layer`, keeping reasons value-free. */
function httpSettingsOf(
	config: Extract<ReturnType<typeof validateMcpServerConfig>, { kind: "http" }>["config"],
	layer: PiFileLayer,
): CheckedHttp {
	const headers = checkHeaders(config.headers, layer);
	if (headers.kind === "refused") return headers;
	const oauth = checkOAuth(config.oauth, layer);
	if (oauth.kind === "refused") return oauth;
	return {
		kind: "ok",
		settings:
			oauth.oauth === undefined ? { headers: headers.headers } : { headers: headers.headers, oauth: oauth.oauth },
	};
}

/** Checks `headers` at `layer`: valid field names, no CR/LF/NUL, no literal secret header in admin layer. */
function checkHeaders(
	raw: Readonly<Record<string, string>> | undefined,
	layer: PiFileLayer,
):
	| { readonly kind: "ok"; readonly headers: Readonly<Record<string, string>> }
	| { readonly kind: "refused"; readonly reason: string } {
	if (raw === undefined) return { kind: "ok", headers: {} };
	const headers: Record<string, string> = {};
	for (const [name, value] of Object.entries(raw)) {
		if (!HEADER_NAME.test(name)) return { kind: "refused", reason: "a header name must be a valid HTTP header name" };
		if (HEADER_CONTROL.test(value))
			return { kind: "refused", reason: "a header value must not contain line breaks or NUL characters" };
		if (layer === "admin" && SENSITIVE_HEADERS.has(name.toLowerCase()) && !isReference(value)) {
			return {
				kind: "refused",
				reason: `"${name}" in the administrator's mcp.json must use "$NAME" or "!command"`,
			};
		}
		headers[name] = value;
	}
	return { kind: "ok", headers };
}

/** Checks `oauth` at `layer`: no variables outside `clientSecret`, no literal `clientSecret` in admin layer. */
function checkOAuth(
	raw: Extract<ReturnType<typeof validateMcpServerConfig>, { kind: "http" }>["config"]["oauth"],
	layer: PiFileLayer,
):
	| { readonly kind: "ok"; readonly oauth: McpFileOAuth | undefined }
	| { readonly kind: "refused"; readonly reason: string } {
	if (raw === undefined) return { kind: "ok", oauth: undefined };
	for (const [field, value] of [
		["clientId", raw.clientId],
		["callbackUrl", raw.callbackUrl],
		["scope", raw.scope],
		["clientName", raw.clientName],
		["authServerMetadataUrl", raw.authServerMetadataUrl],
	] as const) {
		if (value !== undefined && hasVariable(value)) {
			return { kind: "refused", reason: `${UNEXPANDED} (in oauth.${field})` };
		}
	}
	if (layer === "admin" && raw.clientSecret !== undefined && !isReference(raw.clientSecret)) {
		return {
			kind: "refused",
			reason: 'oauth.clientSecret in the administrator\'s mcp.json must use "$NAME" or "!command"',
		};
	}
	const oauth: McpFileOAuth = {
		...(raw.clientId === undefined ? {} : { clientId: raw.clientId }),
		...(raw.clientSecret === undefined ? {} : { clientSecret: raw.clientSecret }),
		...(raw.callbackPort === undefined ? {} : { callbackPort: raw.callbackPort }),
		...(raw.callbackUrl === undefined ? {} : { callbackUrl: raw.callbackUrl }),
		...(raw.scope === undefined ? {} : { scope: raw.scope }),
		...(raw.clientName === undefined ? {} : { clientName: raw.clientName }),
		...(raw.clientRegistration === undefined ? {} : { clientRegistration: raw.clientRegistration }),
		...(raw.authServerMetadataUrl === undefined ? {} : { authServerMetadataUrl: raw.authServerMetadataUrl }),
	};
	return { kind: "ok", oauth: Object.keys(oauth).length === 0 ? undefined : oauth };
}

/** Whether two OAuth settings objects hold the same fields. */
function sameOAuth(a: McpFileOAuth | undefined, b: McpFileOAuth | undefined): boolean {
	if (a === undefined || b === undefined) return a === b;
	return (
		a.clientId === b.clientId &&
		a.clientSecret === b.clientSecret &&
		a.callbackPort === b.callbackPort &&
		a.callbackUrl === b.callbackUrl &&
		a.scope === b.scope &&
		a.clientName === b.clientName &&
		a.clientRegistration === b.clientRegistration &&
		a.authServerMetadataUrl === b.authServerMetadataUrl
	);
}

/** Whether two string records hold the same entries. */
function sameRecord(a: Readonly<Record<string, string>>, b: Readonly<Record<string, string>>): boolean {
	const keys = Object.keys(a);
	return keys.length === Object.keys(b).length && keys.every((key) => Object.hasOwn(b, key) && a[key] === b[key]);
}
