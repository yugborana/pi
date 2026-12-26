// The shell environment plugin's shared contract (`@earendil-works/pi-roam/v1/shell-env`): pi's pure configured-value
// grammar (`"$NAME"`, `"${NAME}"`, `"!command"`), used by server and page validation alike.

export {
	type ConfigValueRef,
	isReference,
	parseConfigValue,
	type Resolved,
	resolveTemplate,
	type TemplatePart,
	variablesOf,
} from "./config-value.ts";
