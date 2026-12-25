// This Pi's `mcp.json` entries checked (`pi-file-config.ts`): each row of what an entry may hold (an HTTP server with
// optional `headers` and `oauth`, a stdio one with a full folder, `enabled: false` whatever else the entry holds,
// `timeout` and `protocol` kept but not applied, `description` ignored) and every refusal (`auth`, `env`, `headers`/
// `oauth` on stdio, literal secrets in the administrator's layer, credentials in an address, variables outside
// `headers` values and `oauth.clientSecret`, bad header names/control chars, a relative folder, a name longer than a
// key, what pi-mcp or the kind's input refuses), one bad entry keeping the rest; no reason quotes a value.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
	hasAuthHeader,
	layerEntriesOf,
	type PiFileEntry,
	type PiFileLayer,
	requiresLoopbackOAuth,
	sameHttpSettings,
} from "../pi-file-config.ts";

/** The entries of `servers`, by name. */
function entries(servers: Record<string, unknown>, layer: PiFileLayer = "pi"): Record<string, PiFileEntry> {
	// The test's entries are JSON.
	return Object.fromEntries(layerEntriesOf(servers as never, layer));
}

/** Entry `entry`'s reason when refused. */
function reason(entry: PiFileEntry | undefined): string {
	assert.equal(entry?.kind, "refused");
	return entry.kind === "refused" ? entry.reason : "";
}

describe("this Pi's mcp.json entries", () => {
	it("keeps an HTTP server, a stdio one without a folder and one with a full folder", () => {
		const got = entries({
			linear: { url: "https://mcp.linear.app/mcp", description: "ignored" },
			bare: { command: "tool" },
		});
		assert.deepEqual(got.linear, {
			kind: "server",
			input: { transport: { kind: "http", url: "https://mcp.linear.app/mcp" } },
			httpSettings: { headers: {} },
			notApplied: [],
		});
		assert.deepEqual(got.bare?.kind === "server" ? got.bare.input : undefined, {
			transport: { kind: "stdio", command: "tool", args: [] },
		});
		const folder = entries({ files: { command: "npx", args: ["-y", "server"], cwd: "/srv/files" } }).files;
		assert.deepEqual(folder?.kind === "server" ? folder.input : undefined, {
			transport: { kind: "stdio", command: "npx", args: ["-y", "server"], folder: "/srv/files" },
		});
	});

	it("keeps HTTP headers (plain, $NAME, !command) and OAuth settings off the transport input", () => {
		const got = entries({
			gateway: {
				url: "https://gateway.example/mcp",
				headers: {
					Authorization: "!echo Bearer $(get-token)",
					"X-Env": "Bearer $GATEWAY_TOKEN",
					"X-Tools": "search,read",
				},
			},
			slack: {
				url: "https://mcp.slack.com/mcp",
				oauth: {
					clientId: "slack-client",
					clientSecret: "!cat /run/secrets/slack",
					callbackUrl: "http://localhost:3118/callback",
					scope: "chat:write",
					authServerMetadataUrl: "https://slack.com/.well-known/oauth-authorization-server",
				},
			},
			cimdOk: {
				url: "https://cimd.example/mcp",
				oauth: { clientRegistration: "cimd", callbackUrl: "http://127.0.0.1:4100/callback" },
			},
			emptyOauth: {
				url: "https://empty.example/mcp",
				oauth: {},
			},
		});
		assert.deepEqual(got.gateway, {
			kind: "server",
			input: { transport: { kind: "http", url: "https://gateway.example/mcp" } },
			httpSettings: {
				headers: {
					Authorization: "!echo Bearer $(get-token)",
					"X-Env": "Bearer $GATEWAY_TOKEN",
					"X-Tools": "search,read",
				},
			},
			notApplied: [],
		});
		assert.deepEqual(got.slack, {
			kind: "server",
			input: { transport: { kind: "http", url: "https://mcp.slack.com/mcp" } },
			httpSettings: {
				headers: {},
				oauth: {
					clientId: "slack-client",
					clientSecret: "!cat /run/secrets/slack",
					callbackUrl: "http://localhost:3118/callback",
					scope: "chat:write",
					authServerMetadataUrl: "https://slack.com/.well-known/oauth-authorization-server",
				},
			},
			notApplied: [],
		});
		assert.equal(got.cimdOk?.kind, "server");
		assert.deepEqual(got.emptyOauth?.kind === "server" ? got.emptyOauth.httpSettings : undefined, {
			headers: {},
		});
	});

	it("keeps `timeout` and `protocol`, noting they aren't applied", () => {
		const got = entries({ slow: { url: "https://example.com/mcp", timeout: 30, protocol: "auto" } }).slow;
		assert.deepEqual(got?.kind === "server" ? got.notApplied : undefined, ["timeout", "protocol"]);
	});

	it("turns an entry with `enabled: false` off whatever else it holds; `enabled` must be a boolean", () => {
		const got = entries({
			off: { url: "https://example.com/mcp", enabled: false, headers: { Authorization: "x" } },
			on: { url: "https://example.com/mcp", enabled: true },
			odd: { url: "https://example.com/mcp", enabled: "no" },
		});
		assert.deepEqual(got.off, { kind: "disabled" });
		assert.equal(got.on?.kind, "server");
		assert.equal(reason(got.odd), "enabled must be true or false");
	});

	it("refuses literal secrets in the administrator's layer while allowing references and non-secret headers", () => {
		const got = entries(
			{
				ok: {
					url: "https://gw.example/mcp",
					headers: { Authorization: "!get-token", "X-Tools": "search" },
					oauth: { clientId: "c", clientSecret: "$SLACK_SECRET", callbackUrl: "http://localhost:3118/callback" },
				},
				badAuth: { url: "https://gw.example/mcp", headers: { Authorization: "Bearer literal" } },
				badProxy: { url: "https://gw.example/mcp", headers: { "proxy-authorization": "Basic abc" } },
				badCookie: { url: "https://gw.example/mcp", headers: { Cookie: "sid=123" } },
				badSecret: { url: "https://gw.example/mcp", oauth: { clientId: "c", clientSecret: "literal-secret" } },
			},
			"admin",
		);
		assert.equal(got.ok?.kind, "server");
		assert.match(reason(got.badAuth), /must use "\$NAME" or "!command"/);
		assert.match(reason(got.badProxy), /must use "\$NAME" or "!command"/);
		assert.match(reason(got.badCookie), /must use "\$NAME" or "!command"/);
		assert.match(reason(got.badSecret), /must use "\$NAME" or "!command"/);
	});

	it("refuses auth, env, HTTP-only fields on stdio, bad headers, bad OAuth, credentials, variables, relative folder and overlong name", () => {
		const got = entries({
			auth: { url: "https://example.com/mcp", auth: { provider: "x" } },
			env: { command: "a", env: { A: "b" } },
			stdioHeaders: { command: "a", headers: { Authorization: "x" } },
			stdioOauth: { command: "a", oauth: { clientId: "c" } },
			badHeaderName: { url: "https://example.com/mcp", headers: { "Bad Name": "x" } },
			badHeaderValue: { url: "https://example.com/mcp", headers: { "X-A": "line1\nline2" } },
			remoteCallback: { url: "https://example.com/mcp", oauth: { callbackUrl: "https://example.com/cb" } },
			cimdBadPath: {
				url: "https://example.com/mcp",
				oauth: { clientRegistration: "cimd", callbackUrl: "http://127.0.0.1/other" },
			},
			oauthVar: { url: "https://example.com/mcp", oauth: { clientId: `\${CLIENT_ID}` } },
			userinfo: { url: "https://user:pass@example.com/mcp" },
			variable: { url: `https://example.com/\${PATH}` },
			argument: { command: "a", args: [`\${KEY}`] },
			relative: { command: "a", cwd: "work" },
			home: { command: "a", cwd: "~/work" },
			notAnObject: "https://example.com",
			neither: { description: "x" },
			sse: { url: "https://example.com/mcp", type: "sse" },
			"files/a~b": { command: "npx" },
			["x".repeat(201)]: { command: "npx" },
			kept: { url: "https://example.com/mcp" },
		});
		for (const name of ["auth", "env"]) assert.match(reason(got[name]), /aren't supported in this Pi's mcp.json yet/);
		for (const name of ["stdioHeaders", "stdioOauth"])
			assert.match(reason(got[name]), /only applies to HTTP servers/);
		assert.match(reason(got.badHeaderName), /valid HTTP header name/);
		assert.match(reason(got.badHeaderValue), /line breaks or NUL/);
		assert.match(reason(got.remoteCallback), /localhost/);
		assert.match(reason(got.cimdBadPath), /path \/callback/);
		assert.match(reason(got.oauthVar), /expands no variables in mcp\.json \(in oauth\.clientId\)/);
		assert.match(reason(got.userinfo), /carries credentials/);
		for (const name of ["variable", "argument"]) assert.match(reason(got[name]), /expands no variables/);
		for (const name of ["relative", "home"]) assert.match(reason(got[name]), /full path/);
		for (const name of ["notAnObject", "neither", "sse", "files/a~b"]) assert.equal(got[name]?.kind, "refused", name);
		assert.equal(got["x".repeat(201)]?.kind, "refused", "a name longer than a key refused");
		assert.match(reason(got["x".repeat(201)]), /at most 200 characters/);
		assert.equal(got.kept?.kind, "server");
	});

	it("has no entries for an empty `mcpServers`", () => {
		assert.equal(layerEntriesOf({}).size, 0);
	});

	it("quotes no value in a reason: an address, a program, its arguments, its folder, a header or an oauth secret", () => {
		const got = layerEntriesOf(
			{
				a: { url: "https://u:m4rk1@example.com/mcp?key=m4rk2" },
				b: { url: `https://example.com/mcp?key=m4rk3\${X}` },
				c: { command: `/opt/m4rk4/\${BIN}` },
				d: { command: "a", args: [`--key=m4rk5\${KEY}`] },
				e: { command: "a", cwd: "m4rk6/work" },
				f: { url: "https://example.com/mcp", headers: { Authorization: "Bearer m4rk7" } },
				g: { command: "a", env: { TOKEN: "m4rk8" } },
				h: { url: "https://example.com/mcp", enabled: "m4rk9" },
				i: { url: `https://example.com/${"m4rk0".repeat(500)}` },
				j: { url: "https://example.com/mcp", oauth: { clientId: "c", clientSecret: "m4rksecret" } },
				k: { url: "https://example.com/mcp", headers: { "X-Bad": "m4rk\nbreak" } },
			},
			"admin",
		);
		for (const [name, entry] of got) {
			assert.equal(entry.kind, "refused", name);
			assert.doesNotMatch(entry.kind === "refused" ? entry.reason : "", /m4rk/, name);
		}
	});
});

describe("HTTP settings helpers", () => {
	it("detects Authorization header, loopback OAuth requirement, and structural equality", () => {
		assert.equal(hasAuthHeader({ authorization: "Bearer x" }), true);
		assert.equal(hasAuthHeader({ "X-Tools": "search" }), false);
		assert.equal(requiresLoopbackOAuth(undefined), false);
		assert.equal(requiresLoopbackOAuth({ scope: "read" }), false);
		assert.equal(requiresLoopbackOAuth({ clientId: "c" }), true);
		assert.equal(requiresLoopbackOAuth({ callbackUrl: "http://localhost:3118/callback" }), true);
		assert.equal(requiresLoopbackOAuth({ callbackPort: 3118 }), true);
		assert.equal(requiresLoopbackOAuth({ clientRegistration: "cimd" }), true);
		assert.equal(
			sameHttpSettings(
				{ headers: { A: "1", B: "2" }, oauth: { clientId: "c" } },
				{ headers: { B: "2", A: "1" }, oauth: { clientId: "c" } },
			),
			true,
		);
		assert.equal(
			sameHttpSettings(
				{ headers: { A: "1" }, oauth: { clientId: "c" } },
				{ headers: { A: "2" }, oauth: { clientId: "c" } },
			),
			false,
		);
		assert.equal(
			sameHttpSettings({ headers: {}, oauth: { clientId: "c1" } }, { headers: {}, oauth: { clientId: "c2" } }),
			false,
		);
	});
});
