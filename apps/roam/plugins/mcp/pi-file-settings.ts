// A kept MCP server's HTTP-only settings (`headers` and `oauth`) read live from this Pi's `mcp.json`
// (`McpPiFileSettings`), mirroring `providers/provider-setup.ts`. Plaintext headers and `oauth.clientSecret` never enter
// `McpStore` or cross the wire. A server not kept from `mcp.json` (or a stdio kept server) yields `{ kind: "none" }`.
// While the keeper hasn't settled a kept HTTP server yet, yields `{ kind: "pending" }` so connections never go out
// without declared headers or OAuth settings. If an entry edit is refused while the previously applied thing stays live,
// the last valid HTTP settings are preserved. Server code of this plugin only.

import { createHash } from "node:crypto";
import {
	type FacetHost,
	int,
	type JsonValue,
	lit,
	map,
	obj,
	oneOf,
	opt,
	type PiRoamPrincipal,
	type Static,
	str,
	type ThingId,
	union,
	type WorkspaceId,
} from "@earendil-works/pi-roam/v1";
import {
	type ConfigState,
	configFile,
	type KeptDeclaration,
	keyedThingId,
	Things,
} from "@earendil-works/pi-roam/v1/server";
import { McpServerId, McpServerKind } from "./contract.ts";
import { McpFile, type McpFileSchema } from "./own.server.ts";
import { McpPiFileKeeper } from "./pi-file.ts";
import { type McpFileOAuth, piFileEntryOf, sameHttpSettings } from "./pi-file-config.ts";
import { mcpPlugin } from "./plugin.ts";

/** This Pi's mcp.json as its schema reads it: the raw entries by name. */
type McpFileValue = Static<typeof McpFileSchema>;

/** Schema for OAuth client settings read from `mcp.json`. */
const PiFileOAuthSchema = obj({
	clientId: opt(str()),
	clientSecret: opt(str()),
	callbackPort: opt(int()),
	callbackUrl: opt(str()),
	scope: opt(str()),
	clientName: opt(str()),
	clientRegistration: opt(oneOf("auto", "dcr", "cimd")),
	authServerMetadataUrl: opt(str()),
});

/** Schema for HTTP-only settings read from `mcp.json`. */
const PiFileHttpSettingsSchema = obj({
	headers: map(str()),
	oauth: opt(PiFileOAuthSchema),
});

/** A kept MCP server's live HTTP settings: none (not kept / stdio), pending (not settled yet), or ready. */
export const PiFileSettings = union([
	obj({ kind: lit("none") }),
	obj({ kind: lit("pending") }),
	obj({
		kind: lit("ready"),
		layer: oneOf("admin", "pi"),
		generation: int({ min: 1 }),
		settings: PiFileHttpSettingsSchema,
		oauthDigest: str(),
	}),
]);

/** A kept MCP server's live HTTP settings (see `PiFileSettings`). */
export type PiFileSettings = Static<typeof PiFileSettings>;

/** The live HTTP settings of one MCP server (`McpPiFileSettings { server }`). Server code of this plugin only. */
export const McpPiFileSettings = mcpPlugin.local("pi-file-settings", {
	version: 1,
	params: { server: McpServerId },
	members: {
		settings: PiFileSettings,
	},
});

/** No settings (not kept from mcp.json, or a stdio server). */
export const NO_FILE_SETTINGS: PiFileSettings = { kind: "none" };

/** Kept server whose active file entry hasn't settled yet. */
const PENDING_FILE_SETTINGS: PiFileSettings = { kind: "pending" };

/** Serves `McpPiFileSettings` on `host`. */
export function serveMcpPiFileSettings(host: FacetHost<PiRoamPrincipal>): void {
	host.serve(McpPiFileSettings, ({ server }, self) => {
		const things = self.get(Things, {});
		const keeper = self.get(McpPiFileKeeper, {});
		const state = self.follow(configFile(self, McpFile).attach);
		// Who keeps the thing and the Pi's id (its kept id's workspace), read once before the object goes live.
		const opened = self.open(
			async (context) => ({
				kept: await things.keptOf({ thing: server }, context),
				pi: await things.pi({}, context),
			}),
			() => {},
		);
		let lastReady: Extract<PiFileSettings, { kind: "ready" }> | undefined;
		return {
			settings: self.derive([state, keeper.settled, keeper.declarations], ([now, settled, declarations]) => {
				if (opened.value.kept === null) return NO_FILE_SETTINGS;
				const next = piFileSettingsOf(server, opened.value.pi, { now, settled, declarations }, lastReady);
				if (next.kind === "ready") lastReady = next;
				else if (next.kind === "none") lastReady = undefined;
				return next;
			}),
		};
	});
}

/**
 * A non-secret digest binding a stored OAuth token to the client credentials and authorization server metadata URL
 * configured in `mcp.json`. Empty string when none of those fields are set.
 */
export function oauthBindingDigest(oauth: McpFileOAuth | undefined): string {
	if (
		oauth === undefined ||
		(oauth.clientId === undefined && oauth.clientSecret === undefined && oauth.authServerMetadataUrl === undefined)
	) {
		return "";
	}
	const hash = createHash("sha256");
	for (const part of [oauth.clientId, oauth.clientSecret, oauth.authServerMetadataUrl]) {
		if (part === undefined) hash.update("0:");
		else hash.update(`1:${Buffer.byteLength(part, "utf8")}:${part}`);
	}
	return hash.digest("hex");
}

/** What `piFileSettingsOf` reads: mcp.json's current state and the keeper's `settled` and `declarations`. */
export type KeptFileInputs = {
	readonly now: ConfigState<McpFileValue, McpFileValue>;
	readonly settled: readonly ThingId[];
	readonly declarations: readonly KeptDeclaration[];
};

/**
 * Resolves kept server `server`'s HTTP settings from `inputs`: keeps `last` when the layer is identical or when a new
 * edit failed validation while the previously applied thing stays live.
 */
export function piFileSettingsOf(
	server: ThingId,
	pi: WorkspaceId,
	{ now, settled, declarations }: KeptFileInputs,
	last: Extract<PiFileSettings, { kind: "ready" }> | undefined,
): PiFileSettings {
	if (!settledSet(settled).has(server)) return last ?? PENDING_FILE_SETTINGS;
	const declaration = declaredBy(declarations, pi).get(server);
	if (declaration === undefined || (declaration.layer !== "admin" && declaration.layer !== "pi")) {
		return last ?? PENDING_FILE_SETTINGS;
	}
	if (declaration.kind !== McpServerKind.name) return NO_FILE_SETTINGS;
	const layer = now.layers[declaration.layer];
	if (layer.kind !== "read") return last ?? PENDING_FILE_SETTINGS;
	const rawServers = (layer.value.mcpServers ?? {}) as Readonly<Record<string, JsonValue>>;
	if (!Object.hasOwn(rawServers, declaration.key)) return last ?? PENDING_FILE_SETTINGS;
	const entry = piFileEntryOf(declaration.key, rawServers[declaration.key]!, declaration.layer);
	if (entry.kind !== "server") return last ?? PENDING_FILE_SETTINGS;
	if (entry.httpSettings === undefined) return NO_FILE_SETTINGS;
	if (last !== undefined && last.layer === declaration.layer && sameHttpSettings(last.settings, entry.httpSettings)) {
		return last;
	}
	return {
		kind: "ready",
		layer: declaration.layer,
		generation: now.generation,
		settings: entry.httpSettings,
		oauthDigest: oauthBindingDigest(entry.httpSettings.oauth),
	};
}

/** Each declarations array mapped by the thing id it keeps (cached weakly per array). */
const byThing = new WeakMap<readonly KeptDeclaration[], ReadonlyMap<ThingId, KeptDeclaration>>();

function declaredBy(declarations: readonly KeptDeclaration[], pi: WorkspaceId): ReadonlyMap<ThingId, KeptDeclaration> {
	let found = byThing.get(declarations);
	if (found === undefined) {
		found = new Map(
			declarations.map((one) => [keyedThingId(pi, { kind: "keyed", thingKind: one.kind, key: one.key }), one]),
		);
		byThing.set(declarations, found);
	}
	return found;
}

/** Each `settled` array as a set (cached weakly per array). */
const settledSets = new WeakMap<readonly ThingId[], ReadonlySet<ThingId>>();

function settledSet(settled: readonly ThingId[]): ReadonlySet<ThingId> {
	let found = settledSets.get(settled);
	if (found === undefined) {
		found = new Set(settled);
		settledSets.set(settled, found);
	}
	return found;
}
