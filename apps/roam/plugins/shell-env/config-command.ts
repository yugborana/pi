// A configured value's command (`"!command"` in models.json, an owner's key value, or this Pi's mcp.json), run through
// `runProgram`: `/bin/sh -c <command>` (Windows: `cmd.exe /d /s /c "<command>"` with `windowsVerbatimArguments`), in the
// server user's home folder, with the server's environment, for at most 10 seconds (pi's), its output bounded to
// 64 KiB and trimmed (empty: a failure, as pi), what it wrote to its errors dropped. One run per use, nothing shared
// (pi's rule: a rotating or single-use output stays right). Its output never leaves memory and no failure says the
// command or what it printed.

import { homedir } from "node:os";
import { ProgramFailed, type ProgramTexts, runProgram } from "./run-program.ts";

/** What a command's run came to: its output, why it gave none, or that the request ended first. */
export type CommandResult =
	| { readonly kind: "value"; readonly value: string }
	| { readonly kind: "failed"; readonly why: CommandFailure }
	| { readonly kind: "stopped" };

/** Why a command gave no value: its exit code, it could not start, ran too long, printed too much, or printed nothing. */
export type CommandFailure =
	| { readonly kind: "exit"; readonly code: number | null }
	| { readonly kind: "start" | "long" | "much" | "empty" };

/** How long a configured value's command may run (pi's). */
const COMMAND_TIMEOUT_MS = 10_000;

/** How much a configured value's command may print on each output. */
const COMMAND_MAX_BYTES = 64 * 1024;

/** Runs configured value command `command` once with caller `texts`; `signal` kills it when it ends first. */
export async function runConfigCommand(
	command: string,
	texts: ProgramTexts,
	signal: AbortSignal,
): Promise<CommandResult> {
	const win32 = process.platform === "win32";
	// Wrap the command in outer quotes with `windowsVerbatimArguments` so `cmd.exe /s /c` strips only ours.
	const [file, args] = win32 ? ["cmd.exe", ["/d", "/s", "/c", `"${command}"`]] : ["/bin/sh", ["-c", command]];
	try {
		const output = await runProgram(file, args, {
			env: process.env,
			cwd: homedir(),
			timeoutMs: COMMAND_TIMEOUT_MS,
			maxBytes: COMMAND_MAX_BYTES,
			signal,
			...(win32 ? { windowsVerbatimArguments: true } : {}),
			texts,
		});
		if (output.code !== 0) return { kind: "failed", why: { kind: "exit", code: output.code } };
		const value = output.stdout.toString("utf8").trim();
		return value === "" ? { kind: "failed", why: { kind: "empty" } } : { kind: "value", value };
	} catch (error) {
		if (!(error instanceof ProgramFailed)) throw error;
		return error.reason === "stopped" ? { kind: "stopped" } : { kind: "failed", why: { kind: error.reason } };
	}
}
