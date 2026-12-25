// Pure unit tests for pi's configured-value grammar (`config-value.ts`): `!command`, `$NAME`/`${NAME}` templates,
// `$$`/`$!` escapes, variable extraction, `isReference`, and template resolution with unset/empty variables.

// biome-ignore-all lint/suspicious/noTemplateCurlyInString: tests literal ${NAME} value syntax.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isReference, parseConfigValue, resolveTemplate, variablesOf } from "../config-value.ts";

describe("config-value parsing and resolution", () => {
	it("parses commands, templates, and escapes", () => {
		assert.deepEqual(parseConfigValue("!echo Bearer tok"), { kind: "command", command: "echo Bearer tok" });
		assert.deepEqual(parseConfigValue("Bearer $TOKEN"), {
			kind: "template",
			parts: [
				{ kind: "literal", value: "Bearer " },
				{ kind: "variable", name: "TOKEN" },
			],
		});
		assert.deepEqual(parseConfigValue("Bearer ${TOKEN}!"), {
			kind: "template",
			parts: [
				{ kind: "literal", value: "Bearer " },
				{ kind: "variable", name: "TOKEN" },
				{ kind: "literal", value: "!" },
			],
		});
		assert.deepEqual(parseConfigValue("$$ literal $!bang ${not-a-name} ${unterminated"), {
			kind: "template",
			parts: [{ kind: "literal", value: "$ literal !bang ${not-a-name} ${unterminated" }],
		});
	});

	it("extracts unique variable names and detects references", () => {
		assert.deepEqual(variablesOf(parseConfigValue("!echo $IGNORED")), []);
		assert.deepEqual(variablesOf(parseConfigValue("$A:${B}:$A")), ["A", "B"]);
		assert.equal(isReference("!cmd"), true);
		assert.equal(isReference("Bearer $TOK"), true);
		assert.equal(isReference("plain"), false);
		assert.equal(isReference("$$literal"), false);
		assert.equal(isReference("$!bang"), false);
	});

	it("resolves templates and reports unset or empty variables", () => {
		const parts =
			parseConfigValue("Bearer $A/$B").kind === "template"
				? (parseConfigValue("Bearer $A/$B") as Extract<ReturnType<typeof parseConfigValue>, { kind: "template" }>)
						.parts
				: [];
		const values: Record<string, string | undefined> = { A: "one", B: "two" };
		assert.deepEqual(
			resolveTemplate(parts, (name) => values[name]),
			{ kind: "value", value: "Bearer one/two" },
		);
		assert.deepEqual(
			resolveTemplate(parts, (name) => (name === "A" ? "" : undefined)),
			{ kind: "missing", names: ["A", "B"] },
		);
	});
});
