import { spawn } from "node:child_process";
import { constants, promises as fs } from "node:fs";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { createRequire } from "node:module";
import { GrokCliError } from "./errors.js";

export type GrokCommandSource = "explicit" | "package" | "path" | "npx";

export interface ResolvedGrokCommand {
  command: string;
  prefixArgs: string[];
  source: GrokCommandSource;
}

export interface ResolveGrokCommandOptions {
  executablePath?: string;
  allowNpx?: boolean;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
}

const versionChecks = new Map<string, Promise<string>>();

async function executable(path: string): Promise<boolean> {
  try {
    await fs.access(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function findOnPath(
  name: string,
  env: NodeJS.ProcessEnv,
): Promise<string | undefined> {
  if (isAbsolute(name) || name.includes("/")) {
    return (await executable(name)) ? name : undefined;
  }
  const directories = (env.PATH ?? process.env.PATH ?? "").split(delimiter);
  const extensions =
    process.platform === "win32"
      ? (env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM").split(";")
      : [""];
  for (const directory of directories) {
    if (!directory) continue;
    for (const extension of extensions) {
      const candidate = join(directory, `${name}${extension}`);
      if (await executable(candidate)) return candidate;
    }
  }
  return undefined;
}

async function resolvePackageBin(cwd: string): Promise<string | undefined> {
  try {
    const consumerRequire = createRequire(resolve(cwd, "package.json"));
    const packageJsonPath = consumerRequire.resolve(
      "@xai-official/grok/package.json",
    );
    const packageJson = JSON.parse(
      await fs.readFile(packageJsonPath, "utf8"),
    ) as { bin?: string | Record<string, string> };
    const relativeBin =
      typeof packageJson.bin === "string"
        ? packageJson.bin
        : packageJson.bin?.grok;
    if (!relativeBin) return undefined;
    const candidate = resolve(dirname(packageJsonPath), relativeBin);
    return (await executable(candidate)) ? candidate : undefined;
  } catch {
    return undefined;
  }
}

/** Resolve Grok without silently downloading or updating anything. */
export async function resolveGrokCommand(
  options: ResolveGrokCommandOptions = {},
): Promise<ResolvedGrokCommand> {
  const cwd = options.cwd ?? process.cwd();
  const env = { ...process.env, ...options.env };
  if (options.executablePath) {
    return {
      command: options.executablePath,
      prefixArgs: [],
      source: "explicit",
    };
  }
  const packageBin = await resolvePackageBin(cwd);
  if (packageBin) {
    return { command: packageBin, prefixArgs: [], source: "package" };
  }
  const pathBin = await findOnPath("grok", env);
  if (pathBin) return { command: pathBin, prefixArgs: [], source: "path" };
  if (options.allowNpx) {
    const npx = await findOnPath("npx", env);
    if (npx) {
      return {
        command: npx,
        prefixArgs: ["-y", "@xai-official/grok@^1"],
        source: "npx",
      };
    }
  }
  throw new GrokCliError(
    "Could not find Grok CLI 1.x. Install @xai-official/grok, put 'grok' on PATH, set executablePath, or explicitly enable allowNpx.",
    { code: "GROK_CLI_NOT_FOUND" },
  );
}

function collectVersion(
  command: ResolvedGrokCommand,
  options: ResolveGrokCommandOptions,
): Promise<string> {
  return new Promise<string>((resolveVersion, reject) => {
    const child = spawn(
      command.command,
      [...command.prefixArgs, "--no-auto-update", "--version"],
      {
        cwd: options.cwd,
        env: { ...process.env, ...options.env },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer | string) => {
      if (stdout.length < 4096) stdout += String(chunk);
    });
    child.stderr.on("data", (chunk: Buffer | string) => {
      if (stderr.length < 4096) stderr += String(chunk);
    });
    child.once("error", (cause) =>
      reject(
        new GrokCliError(`Failed to run Grok CLI: ${cause.message}`, {
          code:
            (cause as NodeJS.ErrnoException).code ?? "GROK_CLI_SPAWN_FAILED",
          cause,
        }),
      ),
    );
    child.once("exit", (exitCode) => {
      if (exitCode !== 0) {
        reject(
          new GrokCliError(
            `Grok CLI version check failed with exit code ${String(exitCode)}.`,
            { code: "GROK_CLI_VERSION_CHECK_FAILED", exitCode, stderr },
          ),
        );
        return;
      }
      const match = `${stdout}\n${stderr}`.match(/\b(\d+)\.(\d+)\.(\d+)\b/);
      if (!match) {
        reject(
          new GrokCliError(
            "Grok CLI returned an unrecognized version string.",
            {
              code: "GROK_CLI_VERSION_UNKNOWN",
              stderr,
            },
          ),
        );
        return;
      }
      if (Number(match[1]) < 1) {
        reject(
          new GrokCliError(
            `Unsupported Grok CLI ${match[0]}; this provider requires Grok CLI >=1.0.0.`,
            { code: "UNSUPPORTED_GROK_CLI_VERSION" },
          ),
        );
        return;
      }
      resolveVersion(match[0]);
    });
  });
}

/** Validate a resolved command once per process-affecting command identity. */
export async function ensureGrokCliVersion(
  command: ResolvedGrokCommand,
  options: ResolveGrokCommandOptions = {},
): Promise<string> {
  const key = JSON.stringify([
    command.command,
    command.prefixArgs,
    options.cwd,
    options.env?.PATH,
  ]);
  let check = versionChecks.get(key);
  if (!check) {
    check = collectVersion(command, options);
    versionChecks.set(key, check);
    void check.catch(() => versionChecks.delete(key));
  }
  return await check;
}

export function clearGrokVersionCacheForTests(): void {
  versionChecks.clear();
}
