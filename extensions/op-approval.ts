import { appendFileSync, existsSync, mkdirSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import type { ExtensionAPI, ExtensionContext, ToolCallEvent } from "@earendil-works/pi-coding-agent";
import { truncateToWidth, visibleWidth, wrapTextWithAnsi } from "@earendil-works/pi-tui";

const HOME = process.env.USERPROFILE || process.env.HOME || ".";
const AUDIT_FILE = join(HOME, ".pi", "agent", "destructive-operation-guard.jsonl");
const SAFE_TOOLS = new Set(["read", "grep", "find", "ls", "update_plan", "pi_choices", "pi_notify"]);
const PREVIEW_MAX_LINES = 3;
const DETAIL_PAGE_SIZE = 12;
const EDIT_DELETE_MIN_LINES = 10;
const EDIT_DELETE_MIN_CHARS = 400;
const AUDIT_SUMMARY_MAX_CHARS = 120;

type Operation = {
	id: string;
	purpose: string;
	risk: string;
	severity: "warning" | "danger";
	display: string;
};

const operations = {
	fileDelete: (display: string): Operation => ({ id: "file-delete", severity: "danger", display, purpose: "Delete or clear local files or directories.", risk: "Deleted local data may be unrecoverable." }),
	fileOverwrite: (display: string): Operation => ({ id: "file-overwrite", severity: "warning", display, purpose: "Overwrite existing local file content.", risk: "The previous file content will be replaced." }),
	dockerStop: (display: string): Operation => ({ id: "docker-stop", severity: "warning", display, purpose: "Stop Docker containers or Compose services.", risk: "Running local containers and services will be interrupted." }),
	dockerDelete: (display: string): Operation => ({ id: "docker-delete", severity: "danger", display, purpose: "Delete Docker containers, images, volumes, networks, or cached resources.", risk: "Docker resources may be removed permanently; volume removal can destroy persistent data." }),
	processStop: (display: string): Operation => ({ id: "process-stop", severity: "warning", display, purpose: "Terminate one or more local processes.", risk: "Running work may be interrupted and unsaved data can be lost." }),
	serviceStop: (display: string): Operation => ({ id: "service-stop", severity: "warning", display, purpose: "Stop, disable, or remove a locally managed service.", risk: "The service will be interrupted; deleting it removes its local registration." }),
	gitDestructive: (display: string): Operation => ({ id: "git-destructive", severity: "danger", display, purpose: "Rewrite Git history, discard changes, force-push, clean untracked files, or force-delete a branch.", risk: "Uncommitted work, untracked files, or remote commit history may be unrecoverable." }),
	databaseDestructive: (display: string): Operation => ({ id: "database-destructive", severity: "danger", display, purpose: "Delete or clear database data or schema objects.", risk: "Database records or schema objects may be permanently removed." }),
	orchestratorDelete: (display: string): Operation => ({ id: "orchestrator-delete", severity: "danger", display, purpose: "Delete infrastructure or orchestrated resources.", risk: "Running workloads or managed infrastructure resources may be removed." }),
	remoteScriptExec: (display: string): Operation => ({ id: "remote-script-exec", severity: "danger", display, purpose: "Download and execute a remote script directly in the shell.", risk: "Unverified remote code will run immediately with your local permissions." }),
	mcpDestructive: (display: string): Operation => ({ id: "mcp-destructive", severity: "danger", display, purpose: "Delete or destroy resources through an MCP server.", risk: "The remote resource may be permanently removed." }),
	uninstall: (display: string): Operation => ({ id: "uninstall", severity: "warning", display, purpose: "Uninstall a dependency or local software package.", risk: "Project dependencies or locally installed software will be removed." }),
	install: (display: string): Operation => ({ id: "install", severity: "warning", display, purpose: "Install software, dependencies, or a container image.", risk: "This downloads and installs code that can modify the project, system, services, or local disk usage." }),
};

function stripQuotedSegments(command: string): string {
	let out = "";
	let quote: "'" | '"' | null = null;
	for (let i = 0; i < command.length; i++) {
		const ch = command[i];
		if (quote) {
			if (ch === "\\" && quote === '"' && i + 1 < command.length) { i++; continue; }
			if (ch === quote) quote = null;
			continue;
		}
		if (ch === "'" || ch === '"') { quote = ch; out += " "; continue; }
		out += ch;
	}
	return out;
}

function hasFileOverwriteRedirect(unquoted: string): boolean {
	const cleaned = unquoted
		.replace(/\b\d*>&\d+\b/g, " ")
		.replace(/(?:&|\d*)>\s*(?:\/dev\/null|nul|null|\$null)\b/gi, " ")
		.replace(/=>|->/g, " ");
	return /(?:^|[\s;(&|])(?:\d*)(?<![><=\-])>(?!>|&)\s*\S/.test(cleaned);
}

const SQL_DESTRUCTIVE_RE = /\b(?:drop\s+(?:database|schema|table|view|index)|truncate\s+(?:table\s+)?(?!-s\b)\S+|delete\s+from)\b/i;
const DB_OR_SCRIPT_RUNNER_RE = /\b(?:psql|mysql|mariadb|sqlite3?|sqlcmd|duckdb|clickhouse-client|mongosh|python(?:3)?|node)\b/i;

function shellOperation(command: string): Operation | undefined {
	const u = stripQuotedSegments(command);
	const ul = u.toLowerCase();

	// 1. Danger rules first so compound commands (e.g. "npm install x && rm -rf y") are never downgraded to warning.
	if (
		/\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|fish|pwsh|powershell|python(?:3)?|node)\b/.test(ul) ||
		/\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n|]*\|\s*(?:iex|invoke-expression)\b/.test(ul)
	) return operations.remoteScriptExec(command);
	if (/\b(?:kubectl\s+delete|helm\s+uninstall|terraform\s+destroy)\b/.test(ul)) return operations.orchestratorDelete(command);
	if (/\bdocker\s+(?:(?:container|image|volume|network|system)\s+)?(?:rm|remove|prune)\b|\bdocker\s+compose\s+rm\b/.test(ul)) return operations.dockerDelete(command);
	if (
		/\bgit\s+(?:clean\s+-[^\n]*(?:f|x)|reset\s+--hard|restore\b|checkout\s+--|stash\s+(?:drop|clear)\b|push\b[^\n]*(?:--force(?:-with-lease)?\b|\s-f\b))/.test(ul) ||
		/\bgit\s+branch\b[^\n]*\s-D\b/.test(u)
	) return operations.gitDestructive(command);
	if (SQL_DESTRUCTIVE_RE.test(u) || (DB_OR_SCRIPT_RUNNER_RE.test(u) && SQL_DESTRUCTIVE_RE.test(command))) return operations.databaseDestructive(command);
	if (
		/\b(?:remove-item|clear-content|remove-itemproperty|del|erase|rmdir|rd|unlink|shred)\b|\brm\s+(?:-[^\n]*[rf]|--(?:recursive|force)|\S+)|\bfind\b[^\n]*(?:-delete|-exec\s+rm\b)|\btruncate\s+-s\s*0\b/.test(ul) ||
		/\b(?:os\.(?:remove|unlink)|shutil\.rmtree|(?:fs|fspromises|require\s*\(\s*['"](?:node:)?fs(?:\/promises)?['"]\s*\))\.(?:rm|unlink)(?:sync)?)\s*\(/i.test(command)
	) return operations.fileDelete(command);

	// 2. Warning rules.
	if (/\bdocker\s+(?:compose\s+)?(?:down|stop|kill)\b/.test(ul)) return operations.dockerStop(command);
	if (/\b(?:stop-service|restart-service|sc\s+(?:stop|delete)|net\s+stop|systemctl\s+(?:stop|disable)|service\s+\S+\s+stop|supervisorctl\s+stop|pm2\s+(?:stop|delete))\b/.test(ul)) return operations.serviceStop(command);
	if (/\b(?:taskkill|stop-process|tskill|killall|pkill|xkill|kill)\b/.test(ul)) return operations.processStop(command);
	if (/\b(?:npm\s+uninstall|pnpm\s+(?:remove|uninstall)|yarn\s+remove|pip(?:3)?\s+uninstall|uv\s+remove|poetry\s+remove|winget\s+uninstall|choco\s+uninstall|scoop\s+uninstall|brew\s+uninstall)\b/.test(ul)) return operations.uninstall(command);
	if (
		/\bdocker\s+(?:pull|build)\b|\bdocker\s+compose\s+(?:pull|build)\b|\bdocker\s+compose\s+up\b[^\n]*(?:--build|\s--build\b)/.test(ul) ||
		/\b(?:npm\s+(?:install|i|ci|add)|pnpm\s+(?:install|i|add)|yarn\s+(?:install|add)|pip(?:3)?\s+install|uv\s+(?:add|sync|pip\s+install)|poetry\s+(?:add|install)|cargo\s+(?:install|add)|go\s+(?:install|get)|winget\s+install|choco\s+install|scoop\s+install|brew\s+install|apt(?:-get)?\s+install|dnf\s+install|pacman\s+-s)\b/.test(ul)
	) return operations.install(command);
	if (hasFileOverwriteRedirect(u) || /\b(?:set-content|out-file|sed\s+-i|perl\s+-pi)\b/.test(ul)) return operations.fileOverwrite(command);
}

function redact(value: unknown, key = ""): unknown {
	if (/(token|secret|password|authorization|api[_-]?key|header|cookie)/i.test(key)) return "[redacted]";
	if (Array.isArray(value)) return value.map((item) => redact(item));
	if (value && typeof value === "object") return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([name, item]) => [name, redact(item, name)]));
	return value;
}

function actionValue(input: Record<string, unknown>): string {
	return ["action", "operation", "command"].map((key) => input[key]).filter((value): value is string => typeof value === "string").join(" ").toLowerCase();
}

function mcpOperation(toolName: string, input: Record<string, unknown>): Operation | undefined {
	const name = toolName.toLowerCase();
	const action = actionValue(input);
	const words = `${name} ${action}`;
	const display = `${toolName}\n${JSON.stringify(redact(input), null, 2)}`;
	if (/\b(?:kubectl[_-]?delete|terraform[_-]?destroy|destroy[_-]?(?:stack|deployment|resource)|delete[_-]?(?:stack|deployment|namespace))\b/.test(words)) return operations.orchestratorDelete(display);
	if (/\b(?:drop[_-]?(?:database|schema|table|view|index)|truncate[_-]?table|delete[_-]?(?:record|row|database))\b/.test(words)) return operations.databaseDestructive(display);
	if (/\b(?:delete|remove|destroy|purge|prune|drop)[_-]/.test(words) || /\b(?:delete|remove|destroy|purge|prune|drop)\b/.test(action)) return operations.mcpDestructive(display);
	if (/\b(?:stop|kill|terminate|shutdown)[_-]/.test(words) || /\b(?:stop|kill|terminate|shutdown)\b/.test(action)) return operations.processStop(display);
	if (/\b(?:uninstall|remove[_-]?(?:package|dependency))\b/.test(words)) return operations.uninstall(display);
	if (/\b(?:install|add[_-]?(?:package|dependency))\b/.test(words)) return operations.install(display);
}

export function detectProtectedOperation(event: ToolCallEvent, cwd: string): Operation | undefined {
	const input = event.input as Record<string, unknown>;
	if (SAFE_TOOLS.has(event.toolName)) return;
	if ((event.toolName === "bash" || event.toolName === "powershell") && typeof input.command === "string") return shellOperation(input.command);
	if (event.toolName === "write" && typeof input.path === "string") {
		const targetPath = resolve(cwd, input.path);
		if (!existsSync(targetPath)) return;
		const content = typeof input.content === "string" ? input.content : "";
		const lineCount = content.length === 0 ? 0 : content.split(/\r?\n/).length;
		const display = content.trim().length > 0
			? `write ${input.path} (${lineCount} lines, ${content.length} chars)\n${content}`
			: `write ${input.path} (empty file — clears existing content)`;
		return operations.fileOverwrite(display);
	}
	if (event.toolName === "edit" && typeof input.path === "string" && Array.isArray(input.edits)) {
		const clearedBlocks = input.edits
			.filter((edit): edit is { oldText: string; newText: string } =>
				Boolean(edit) && typeof edit === "object" &&
				typeof (edit as { oldText?: unknown }).oldText === "string" && (edit as { oldText: string }).oldText.length > 0 &&
				typeof (edit as { newText?: unknown }).newText === "string" && (edit as { newText: string }).newText.trim().length === 0
			)
			.map((edit) => edit.oldText);
		if (clearedBlocks.length === 0) return;
		const deletedChars = clearedBlocks.reduce((sum, block) => sum + block.length, 0);
		const deletedLines = clearedBlocks.reduce((sum, block) => sum + block.split(/\r?\n/).length, 0);
		let clearsMostOfFile = false;
		try {
			const size = statSync(resolve(cwd, input.path)).size;
			if (size > 0 && deletedChars >= size * 0.8) clearsMostOfFile = true;
		} catch { /* File may not exist or be unreadable; fall back to size/line thresholds. */ }
		if (deletedLines < EDIT_DELETE_MIN_LINES && deletedChars < EDIT_DELETE_MIN_CHARS && !clearsMostOfFile) return;
		return operations.fileDelete(`edit ${input.path} (clearing ${deletedLines} lines, ${deletedChars} chars)\n${clearedBlocks.join("\n---\n")}`);
	}
	return mcpOperation(event.toolName, input);
}

type Approval = "once" | "session" | "deny";
type AuditApproval = Approval | "session-allowed";

export function summarizeDisplay(display: string): string {
	const redacted = display
		.replace(/\b(Bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[redacted]")
		.replace(/((?:token|secret|password|passwd|api[_-]?key|authorization)\s*[:=]\s*["']?)[^\s"'&;]+/gi, "$1[redacted]")
		.replace(/\s+/g, " ")
		.trim();
	return redacted.length > AUDIT_SUMMARY_MAX_CHARS ? `${redacted.slice(0, AUDIT_SUMMARY_MAX_CHARS - 1)}…` : redacted;
}

function audit(operation: Operation, tool: string, approval: AuditApproval): void {
	try {
		mkdirSync(dirname(AUDIT_FILE), { recursive: true });
		appendFileSync(AUDIT_FILE, `${JSON.stringify({
			timestamp: new Date().toISOString(),
			operation: operation.id,
			tool,
			approval,
			approved: approval !== "deny",
			summary: summarizeDisplay(operation.display),
		})}\n`, "utf8");
	} catch { /* Audit failures must not prevent the approval decision. */ }
}

function previewLines(display: string, contentWidth: number): string[] {
	const maxWidth = Math.max(10, contentWidth - 2);
	const raw = display.split(/\r?\n/).map((line) => line.replace(/\t/g, "   ").trimEnd()).filter((line) => line.length > 0);
	const shown = raw.slice(0, PREVIEW_MAX_LINES).map((line) => `  ${truncateToWidth(line, maxWidth, "…")}`);
	const truncatedLine = raw.slice(0, PREVIEW_MAX_LINES).some((line) => visibleWidth(line) > maxWidth);
	if (raw.length > PREVIEW_MAX_LINES || truncatedLine) {
		shown.push(`  … (${raw.length} lines total — select "View full command" to inspect)`);
	}
	return shown;
}

function ruleLine(width: number, label = ""): string {
	const inner = Math.max(10, width - 2);
	if (!label) return ` ${"─".repeat(inner)}`;
	const prefix = `─ ${label} `;
	const rem = Math.max(2, inner - visibleWidth(prefix));
	return ` ${prefix}${"─".repeat(rem)}`;
}

async function confirmOperation(ctx: ExtensionContext, operation: Operation, tool: string): Promise<Approval> {
	return ctx.ui.custom<Approval>((tui, theme, _kb, done) => {
		let viewDetails = false;
		let selected = operation.severity === "danger" ? 3 : 1;
		let page = 0;

		return {
			render: (width: number) => {
				const contentWidth = Math.max(20, width - 2);
				const pad = (line: string) => ` ${truncateToWidth(line, contentWidth, "…")}`;

				if (viewDetails) {
					const wrapped = wrapTextWithAnsi(operation.display.replace(/\t/g, "   "), contentWidth);
					const totalPages = Math.max(1, Math.ceil(wrapped.length / DETAIL_PAGE_SIZE));
					page = Math.max(0, Math.min(page, totalPages - 1));
					return [
						theme.fg("accent", truncateToWidth(ruleLine(width, `Full command · Page ${page + 1}/${totalPages}`), width, "…")),
						...wrapped.slice(page * DETAIL_PAGE_SIZE, (page + 1) * DETAIL_PAGE_SIZE).map((line) => ` ${line}`),
						theme.fg("dim", ruleLine(width)),
						pad(theme.fg("dim", "↑/↓ scroll  ·  ←/→/Esc return")),
					];
				}

				const isDanger = operation.severity === "danger";
				const tag = `${isDanger ? "⚠ DANGER" : "! WARNING"} · ${operation.id}`;
				const choices = ["View full command", "Allow once", `Always allow ${operation.id} this session`, "Deny"];
				const preview = previewLines(operation.display, contentWidth).map((line) => pad(theme.fg("dim", line)));
				return [
					theme.fg(isDanger ? "error" : "warning", theme.bold(truncateToWidth(ruleLine(width, tag), width, "…"))),
					pad(operation.purpose),
					pad(theme.fg("dim", `Risk: ${operation.risk}`)),
					pad(theme.fg("dim", `Tool: ${tool}`)),
					...preview,
					"",
					...choices.map((choice, index) => {
						const active = index === selected;
						const label = `${active ? "›" : " "} ${index + 1}. ${choice}`;
						if (!active) return pad(label);
						return pad(theme.fg(index === 3 ? "error" : "accent", theme.bold(label)));
					}),
					theme.fg("dim", ruleLine(width)),
					pad(theme.fg("dim", "↑/↓ select  ·  Enter confirm  ·  Esc deny")),
				];
			},
			invalidate: () => {},
			handleInput: (data) => {
				if (viewDetails) {
					if (data === "\x1b" || data === "\x1b[D" || data === "\x1b[C") viewDetails = false;
					else if (data === "\x1b[A" || data === "k") page--;
					else if (data === "\x1b[B" || data === "j") page++;
					tui.requestRender(); return;
				}
				if (data === "\x1b") { done("deny"); return; }
				if (data === "\x1b[A" || data === "k") selected = (selected + 3) % 4;
				else if (data === "\x1b[B" || data === "j") selected = (selected + 1) % 4;
				else if (data === "\r" || data === "\n") {
					if (selected === 0) viewDetails = true;
					else done(selected === 1 ? "once" : selected === 2 ? "session" : "deny");
				}
				tui.requestRender();
			},
		};
	});
}

export default function destructiveOperationGuard(pi: ExtensionAPI) {
	const sessionAllowed = new Set<string>();

	pi.registerCommand("op-approval", {
		description: "View or reset session-level operation approvals",
		handler: async (args, ctx) => {
			const arg = args.trim().toLowerCase();
			if (arg === "reset" || arg === "clear") {
				const count = sessionAllowed.size;
				sessionAllowed.clear();
				ctx.ui.notify(count > 0 ? `Cleared ${count} session approval(s).` : "No active session approvals.", "info");
				return;
			}
			if (sessionAllowed.size === 0) {
				ctx.ui.notify("No session-level approvals active. All protected operations require confirmation.", "info");
				return;
			}
			const list = Array.from(sessionAllowed).sort().join(", ");
			if (ctx.mode !== "tui" || !ctx.hasUI) {
				ctx.ui.notify(`Session-allowed operations: ${list}`, "info");
				return;
			}
			const shouldClear = await ctx.ui.confirm(
				"Session-level operation approvals",
				`Currently allowed without prompting this session:\n${list}\n\nClear all session approvals and require confirmation again?`,
			);
			if (shouldClear) {
				sessionAllowed.clear();
				ctx.ui.notify("Cleared all session approvals.", "info");
			}
		},
	});

	// This state lives only in the extension instance. A session start, including
	// resume and fork, deliberately receives no approvals from another session.
	pi.on("session_start", () => sessionAllowed.clear());
	pi.on("tool_call", async (event, ctx) => {
		const operation = detectProtectedOperation(event, ctx.cwd);
		if (!operation) return;
		if (sessionAllowed.has(operation.id)) {
			audit(operation, event.toolName, "session-allowed");
			return;
		}
		if (ctx.mode !== "tui" || !ctx.hasUI) return { block: true, reason: "Destructive Operation Guard requires an interactive approval dialog." };
		const approval = await confirmOperation(ctx, operation, event.toolName);
		audit(operation, event.toolName, approval);
		if (approval === "session") sessionAllowed.add(operation.id);
		if (approval === "deny") return { block: true, reason: `Blocked by Destructive Operation Guard: user denied ${operation.id}.` };
	});
}
