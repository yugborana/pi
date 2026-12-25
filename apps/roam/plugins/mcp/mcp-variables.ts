// The login shell's variables that this Pi's `mcp.json` headers and `oauth.clientSecret` read (`serveMcpVariables`),
// mirroring `providers/provider-variables.ts`: one follower of `pi.shell-env` whose names are the union of variable
// references in the active `McpFile` entries. Values stay in memory only, never logged.

import {
	arr,
	contribute,
	type FacetHost,
	type JsonValue,
	map,
	method,
	obj,
	type PiRoamPrincipal,
	type Static,
	str,
} from "@earendil-works/pi-roam/v1";
import { type ConfigState, configFile, type KeptDeclaration } from "@earendil-works/pi-roam/v1/server";
import { ShellVariableFollowers } from "@earendil-works/pi-roam/v1/server/shell-env";
import { parseConfigValue, variablesOf } from "./config-value.ts";
import { McpFile, type McpFileSchema } from "./own.server.ts";
import { McpPiFileKeeper } from "./pi-file.ts";
import { piFileEntryOf } from "./pi-file-config.ts";
import { mcpPlugin } from "./plugin.ts";

/** This Pi's mcp.json as its schema reads it. */
type McpFileValue = Static<typeof McpFileSchema>;

/** The mcp plugin as a follower of the login shell's variables. */
export const MCP_VARIABLES_FOLLOWER = mcpPlugin.id("variables");

/** What `read` answers: present values, missing names, and stopped names. */
const ReadAnswer = obj({ values: map(str()), missing: arr(str()), stopped: arr(str()) });
type ReadAnswer = Static<typeof ReadAnswer>;

/** Reads login-shell variables referenced in this Pi's `mcp.json`. Server code of this plugin only. */
export const McpVariables = mcpPlugin.local("variables", {
	version: 1,
	params: {},
	members: {
		read: method(obj({ names: arr(str()) }), ReadAnswer),
	},
});

/** A followed variable's state (see `providers/provider-variables.ts`). */
type VariableState =
	| { readonly kind: "pending" }
	| { readonly kind: "present"; readonly value: string }
	| { readonly kind: "missing" }
	| { readonly kind: "stopped" };

/** Serves `McpVariables` on `host`, followed for the server's life. */
export function serveMcpVariables(host: FacetHost<PiRoamPrincipal>): void {
	host.serve(
		McpVariables,
		(_params, self) => {
			const keeper = self.get(McpPiFileKeeper, {});
			const file = self.follow(configFile(self, McpFile).attach);
			const states = new Map<string, VariableState>();
			const waiters = new Set<() => void>();
			const changedStates = () => {
				for (const wake of waiters) wake();
			};
			const names = self.derive([keeper.declarations, file], ([declarations, state]) => {
				const all = new Set<string>();
				for (const text of fileValues(declarations as readonly KeptDeclaration[], state)) {
					for (const name of variablesOf(parseConfigValue(text))) all.add(name);
				}
				return [...all].sort();
			});
			self.on(names, async ({ value }) => {
				const now = new Set(value);
				for (const name of [...states.keys()]) if (!now.has(name)) states.delete(name);
				for (const name of now) if (!states.has(name)) states.set(name, { kind: "pending" });
				changedStates();
			});
			self.contribute(ShellVariableFollowers, [
				{
					follower: MCP_VARIABLES_FOLLOWER,
					names,
					changed: async (variable, value) => {
						states.set(
							variable,
							value === undefined || value === "" ? { kind: "missing" } : { kind: "present", value },
						);
						changedStates();
					},
					notFollowed: async (variables) => {
						const listed = new Set(variables);
						for (const [name, state] of states) {
							if (state.kind === "stopped" && !listed.has(name)) states.set(name, { kind: "pending" });
						}
						for (const name of listed) states.set(name, { kind: "stopped" });
						changedStates();
					},
				},
			]);
			const answer = (wanted: readonly string[], seen: Set<string>): ReadAnswer | undefined => {
				const found: ReadAnswer = { values: {}, missing: [], stopped: [] };
				let waiting = false;
				for (const name of wanted) {
					const state = states.get(name);
					if (state !== undefined) seen.add(name);
					else if (seen.has(name)) {
						found.missing.push(name);
						continue;
					}
					if (state === undefined || state.kind === "pending") waiting = true;
					else if (state.kind === "present") found.values[name] = state.value;
					else if (state.kind === "missing") found.missing.push(name);
					else found.stopped.push(name);
				}
				return waiting ? undefined : found;
			};
			return {
				read: async ({ names: wanted }, ctx) => {
					const seen = new Set<string>();
					const now = answer(wanted, seen);
					if (now !== undefined) return now;
					const signal = ctx.abortSignal;
					return new Promise<ReadAnswer>((resolve, reject) => {
						const done = () => {
							waiters.delete(wake);
							signal?.removeEventListener("abort", aborted);
						};
						const wake = () => {
							const found = answer(wanted, seen);
							if (found === undefined) return;
							done();
							resolve(found);
						};
						const aborted = () => {
							done();
							reject(signal?.reason);
						};
						waiters.add(wake);
						signal?.addEventListener("abort", aborted, { once: true });
						if (signal?.aborted === true) aborted();
					});
				},
			};
		},
		{ untraced: true },
	);
	contribute(host, mcpPlugin.id("variables-held"), (self) => void self.get(McpVariables, {}));
}

/** Yields every configured header value and `oauth.clientSecret` from active `mcp.json` entries. */
function* fileValues(
	declarations: readonly KeptDeclaration[],
	state: ConfigState<McpFileValue, McpFileValue>,
): Generator<string> {
	for (const { layer, key } of declarations) {
		if (layer !== "admin" && layer !== "pi") continue;
		const read = state.layers[layer];
		const rawServers =
			read.kind === "read" ? ((read.value.mcpServers ?? {}) as Readonly<Record<string, JsonValue>>) : undefined;
		if (rawServers === undefined || !Object.hasOwn(rawServers, key)) continue;
		const entry = piFileEntryOf(key, rawServers[key]!, layer);
		if (entry.kind !== "server" || entry.httpSettings === undefined) continue;
		for (const value of Object.values(entry.httpSettings.headers)) yield value;
		if (entry.httpSettings.oauth?.clientSecret !== undefined) yield entry.httpSettings.oauth.clientSecret;
	}
}
