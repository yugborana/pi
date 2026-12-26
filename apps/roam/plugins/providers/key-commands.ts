// A key value's command (`"!command"` in models.json or an owner's key value), run for one request through shell-env's
// shared runner (`runConfigCommand`): nothing shared between requests, values kept in memory, never quoted on failure.

import {
	type CommandFailure,
	type CommandResult,
	type ProgramTexts,
	runConfigCommand,
} from "@earendil-works/pi-roam/v1/server/shell-env";

export type { CommandFailure, CommandResult };

/** The runner's texts, each telling one failure apart (no command or output in any). */
const TEXTS: ProgramTexts = {
	start: "providers: a key command could not start",
	long: "providers: a key command took too long",
	much: "providers: a key command printed too much",
	stopped: "providers: a key command was stopped",
};

/** Runs key command `command` for one request; `signal` (the request's) kills it when it ends first. */
export function runKeyCommand(command: string, signal: AbortSignal): Promise<CommandResult> {
	return runConfigCommand(command, TEXTS, signal);
}
