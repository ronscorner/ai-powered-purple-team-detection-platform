import { execFile } from "child_process";
import { mkdir, readFile, writeFile } from "fs/promises";
import { dirname, join } from "path";
import { promisify } from "util";
import { NextResponse } from "next/server";

const execFileAsync = promisify(execFile);
const SSH_FLAGS = [
  "-o",
  "StrictHostKeyChecking=no",
  "-o",
  "BatchMode=yes",
  "-o",
  "ConnectTimeout=30"
];
const SSH_TIMEOUT_MS = 90_000;
const SSH_MAX_ATTEMPTS = 2;
const SSH_RETRY_DELAY_MS = 1_500;
const CACHE_TTL_MS = 5 * 60_000;
const CACHE_FILE_PATH = join(process.cwd(), ".cache", "atomic-tests-cache.json");
const JSON_START_MARKER = "__ATOMIC_TESTS_JSON_START__";
const JSON_END_MARKER = "__ATOMIC_TESTS_JSON_END__";

type AtomicTest = { test_number: number; name: string };
type AtomicMap = Record<string, AtomicTest[]>;
type AtomicSuccessPayload = {
  count: number;
  debug: {
    attempts: number;
    attemptErrors: Array<{
      attempt: number;
      message: string;
      stderr: null | string;
      stdout: null | string;
    }>;
    durationMs: number;
    bridgeHost: string;
    bridgeUser: string;
    timeoutMs: number;
    targetHost: string;
    targetUser: string;
  };
  raw: string;
  source: string;
  tests: AtomicMap;
};

type AtomicCacheEntry = {
  cachedAt: number;
  payload: AtomicSuccessPayload;
};

type RemoteExecutionConfig = {
  atomicModulePath: string;
  bridgeHost: string;
  bridgeUser: string;
  targetHost: string;
  targetPassword: string;
  targetUser: string;
};

let atomicTestsCache: AtomicCacheEntry | null = null;

function getExecutionConfig(): null | RemoteExecutionConfig {
  const bridgeHost = process.env.EXECUTION_BRIDGE_HOST?.trim() ?? "";
  const bridgeUser = process.env.EXECUTION_BRIDGE_USER?.trim() ?? "";
  const targetHost = process.env.WINRM_TARGET_HOST?.trim() ?? "";
  const targetUser = process.env.WINRM_TARGET_USER?.trim() ?? "";
  const targetPassword = process.env.WINRM_TARGET_PASSWORD?.trim() ?? "";
  const atomicModulePath =
    process.env.ATOMIC_RED_TEAM_MODULE_PATH?.trim() ??
    "C:\\AtomicRedTeam\\invoke-atomicredteam\\Invoke-AtomicRedTeam.psd1";

  if (!bridgeHost || !bridgeUser || !targetHost || !targetUser || !targetPassword) {
    return null;
  }

  return {
    atomicModulePath,
    bridgeHost,
    bridgeUser,
    targetHost,
    targetPassword,
    targetUser
  };
}

function buildRemotePowerShellScript(config: RemoteExecutionConfig) {
  return [
    "& {",
    "  $results = [ordered]@{}",
    `  Import-Module '${config.atomicModulePath.replace(/'/g, "''")}' -Force -ErrorAction Stop`,
    "  $folders = Get-ChildItem 'C:\\AtomicRedTeam\\atomics' -Directory",
    "  foreach ($folder in $folders) {",
    "    $techniqueId = [string]$folder.Name",
    "    if ([string]::IsNullOrWhiteSpace($techniqueId)) { continue }",
    "    $results[$techniqueId] = @()",
    "    $yamlPath = Join-Path $folder.FullName \"$techniqueId.yaml\"",
    "    if (Test-Path -LiteralPath $yamlPath) {",
    "      try {",
    "        $yaml = Get-Content -LiteralPath $yamlPath -Raw | ConvertFrom-Yaml",
    "        if ($null -ne $yaml -and $null -ne $yaml.atomic_tests) {",
    "          $index = 0",
    "          foreach ($test in @($yaml.atomic_tests)) {",
    "            $name = [string]$test.name",
    "            if ([string]::IsNullOrWhiteSpace($name)) { continue }",
    "            $index++",
    "            $results[$techniqueId] += [pscustomobject]@{",
    "              test_number = $index",
    "              name = $name",
    "            }",
    "          }",
    "        }",
    "      } catch {",
    "        # Leave the technique entry in place even if a YAML file cannot be parsed.",
    "      }",
    "    }",
    "  }",
    `  Write-Output '${JSON_START_MARKER}'`,
    "  [pscustomobject]@{ tests = $results } | ConvertTo-Json -Depth 8 -Compress",
    `  Write-Output '${JSON_END_MARKER}'`,
    "}"
  ].join("\n");
}

function buildBridgeScript(config: RemoteExecutionConfig) {
  const encodedCommand = Buffer.from(
    buildRemotePowerShellScript(config),
    "utf16le"
  ).toString("base64");

  return [
    `{ printf '%s\\n' 'powershell -NoProfile -NonInteractive -EncodedCommand ${encodedCommand}' 'exit'; } |`,
    `  evil-winrm -i ${config.targetHost} -u '${config.targetUser}' -p '${config.targetPassword}' 2>/dev/null |`,
    "  sed 's/\\x1b\\[[0-9;]*[a-zA-Z]//g'"
  ].join("\n");
}

function summarizeExecError(
  error: { message?: string; stderr?: string; stdout?: string },
  config: null | RemoteExecutionConfig
) {
  const combined = [error.stderr, error.stdout, error.message].filter(Boolean).join("\n");

  if (combined.includes("No route to host")) {
    return `Remote execution target unreachable${config ? ` (${config.targetHost}:5985)` : ""}.`;
  }

  if (combined.includes("Connection timed out")) {
    return "Connection timed out while reaching the configured execution environment.";
  }

  return error.message ?? "Remote atomic discovery command failed";
}

function parseOutput(raw: string): AtomicMap {
  const cleaned = raw
    .replace(/\*[^*]*WinRM\* PS [^>]+>\s*/g, "")
    .replace(/\[\?25[lh]/g, "")
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "");
  const markerStart = cleaned.indexOf(JSON_START_MARKER);
  const markerEnd = cleaned.indexOf(JSON_END_MARKER);

  if (markerStart === -1 || markerEnd === -1 || markerEnd <= markerStart) {
    return {};
  }

  try {
    const jsonPayload = cleaned
      .slice(markerStart + JSON_START_MARKER.length, markerEnd)
      .trim();
    const parsed = JSON.parse(jsonPayload) as { tests?: AtomicMap };
    return parsed.tests ?? {};
  } catch {
    return {};
  }
}

function sleep(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isFreshCache(cacheEntry: AtomicCacheEntry, now: number) {
  return now - cacheEntry.cachedAt < CACHE_TTL_MS;
}

async function readDiskCache(): Promise<AtomicCacheEntry | null> {
  try {
    const raw = await readFile(CACHE_FILE_PATH, "utf8");
    const parsed = JSON.parse(raw) as Partial<AtomicCacheEntry>;

    if (
      typeof parsed.cachedAt !== "number" ||
      !parsed.payload ||
      typeof parsed.payload !== "object" ||
      typeof parsed.payload.count !== "number" ||
      !parsed.payload.tests ||
      typeof parsed.payload.tests !== "object"
    ) {
      return null;
    }

    return parsed as AtomicCacheEntry;
  } catch {
    return null;
  }
}

async function writeDiskCache(cacheEntry: AtomicCacheEntry) {
  await mkdir(dirname(CACHE_FILE_PATH), { recursive: true });
  await writeFile(CACHE_FILE_PATH, JSON.stringify(cacheEntry), "utf8");
}

export async function GET(request: Request) {
  const includeRaw = new URL(request.url).searchParams.get("debug") === "1";
  const now = Date.now();

  if (atomicTestsCache && isFreshCache(atomicTestsCache, now)) {
    return NextResponse.json({
      ...(includeRaw ? { raw: atomicTestsCache.payload.raw } : {}),
      tests: atomicTestsCache.payload.tests,
      count: atomicTestsCache.payload.count,
      source: "cache",
      debug: atomicTestsCache.payload.debug
    });
  }

  const diskCache = await readDiskCache();
  if (diskCache && isFreshCache(diskCache, now)) {
    atomicTestsCache = diskCache;

    return NextResponse.json({
      ...(includeRaw ? { raw: diskCache.payload.raw } : {}),
      tests: diskCache.payload.tests,
      count: diskCache.payload.count,
      source: "disk-cache",
      debug: diskCache.payload.debug
    });
  }

  const config = getExecutionConfig();
  if (!config) {
    return NextResponse.json(
      {
        tests: {},
        count: 0,
        source: "config-missing",
        error:
          "Remote atomic discovery is not configured. Set EXECUTION_BRIDGE_HOST, EXECUTION_BRIDGE_USER, WINRM_TARGET_HOST, WINRM_TARGET_USER, and WINRM_TARGET_PASSWORD."
      },
      { status: 400 }
    );
  }

  const bridgeScript = buildBridgeScript(config);
  const startedAt = now;
  const attemptErrors: Array<{
    attempt: number;
    message: string;
    stderr: null | string;
    stdout: null | string;
  }> = [];
  let raw = "";

  for (let attempt = 1; attempt <= SSH_MAX_ATTEMPTS; attempt += 1) {
    try {
      const { stdout } = await execFileAsync(
        "ssh",
        [...SSH_FLAGS, `${config.bridgeUser}@${config.bridgeHost}`, bridgeScript],
        { timeout: SSH_TIMEOUT_MS }
      );
      raw = stdout;
      break;
    } catch (error: unknown) {
      const execError = error as { message?: string; stderr?: string; stdout?: string };
      attemptErrors.push({
        attempt,
        message: summarizeExecError(execError, config),
        stderr: execError.stderr ?? null,
        stdout: execError.stdout ?? null
      });

      if (attempt < SSH_MAX_ATTEMPTS) {
        await sleep(SSH_RETRY_DELAY_MS);
        continue;
      }

      return NextResponse.json(
        {
          raw: execError.stdout ?? "",
          tests: {},
          error: summarizeExecError(execError, config),
          stderr: execError.stderr ?? null,
          source: "live-error",
          debug: {
            bridgeHost: config.bridgeHost,
            bridgeUser: config.bridgeUser,
            targetHost: config.targetHost,
            targetUser: config.targetUser,
            attempts: SSH_MAX_ATTEMPTS,
            timeoutMs: SSH_TIMEOUT_MS,
            durationMs: Date.now() - startedAt,
            attemptErrors
          }
        },
        { status: 500 }
      );
    }
  }

  const tests = parseOutput(raw);
  const payload: AtomicSuccessPayload = {
    raw,
    tests,
    count: Object.keys(tests).length,
    source: "live",
    debug: {
      bridgeHost: config.bridgeHost,
      bridgeUser: config.bridgeUser,
      targetHost: config.targetHost,
      targetUser: config.targetUser,
      attempts: attemptErrors.length + 1,
      timeoutMs: SSH_TIMEOUT_MS,
      durationMs: Date.now() - startedAt,
      attemptErrors
    }
  };

  atomicTestsCache = {
    cachedAt: Date.now(),
    payload
  };

  try {
    await writeDiskCache(atomicTestsCache);
  } catch {
    // Ignore cache persistence failures and return the live response.
  }

  return NextResponse.json({
    ...(includeRaw ? { raw: payload.raw } : {}),
    tests: payload.tests,
    count: payload.count,
    source: payload.source,
    debug: payload.debug
  });
}
