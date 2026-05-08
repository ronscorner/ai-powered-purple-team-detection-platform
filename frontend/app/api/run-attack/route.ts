import { spawn } from "child_process";
import type { ChildProcess } from "child_process";
import { NextResponse } from "next/server";

const SSH_FLAGS = [
  "-o",
  "StrictHostKeyChecking=no",
  "-o",
  "BatchMode=yes",
  "-o",
  "ConnectTimeout=30"
];
const TECHNIQUE_RE = /^T\d{4}(\.\d{3})?$/;

type RemoteExecutionConfig = {
  atomicModulePath: string;
  bridgeHost: string;
  bridgeUser: string;
  targetHost: string;
  targetPassword: string;
  targetUser: string;
};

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

function buildPowerShellScript(
  config: RemoteExecutionConfig,
  technique: string,
  testNumber: number,
  runMarker: string
) {
  return [
    "& {",
    "  $ErrorActionPreference = 'Continue'",
    "  $ProgressPreference = 'SilentlyContinue'",
    `  $atomicRunMarker = '${runMarker}'`,
    "  $markerFile = Join-Path $env:TEMP ($atomicRunMarker + '.txt')",
    '  Write-Output ("ATOMIC_RUN_START::{0}" -f $atomicRunMarker)',
    '  eventcreate /T INFORMATION /ID 777 /L APPLICATION /SO AtomicExecution /D $atomicRunMarker | Out-Null',
    '  Set-Content -LiteralPath $markerFile -Value $atomicRunMarker -Encoding ASCII -Force',
    `  Import-Module '${config.atomicModulePath.replace(/'/g, "''")}' -Force -ErrorAction Stop`,
    `  Invoke-AtomicTest ${technique} -TestNumbers ${testNumber}`,
    '  eventcreate /T INFORMATION /ID 778 /L APPLICATION /SO AtomicExecution /D $atomicRunMarker | Out-Null',
    '  Remove-Item -LiteralPath $markerFile -Force -ErrorAction SilentlyContinue',
    '  Write-Output ("ATOMIC_RUN_END::{0}" -f $atomicRunMarker)',
    "}"
  ].join("\n");
}

function buildBridgeScript(
  config: RemoteExecutionConfig,
  technique: string,
  testNumber: number,
  runMarker: string
) {
  const encodedPowerShell = Buffer.from(
    buildPowerShellScript(config, technique, testNumber, runMarker),
    "utf16le"
  ).toString("base64");

  return (
    `{ printf '%s\\n' 'powershell -NoProfile -NonInteractive -EncodedCommand ${encodedPowerShell}' 'exit'; } |` +
    ` evil-winrm -i ${config.targetHost} -u '${config.targetUser}' -p '${config.targetPassword}' 2>&1`
  );
}

function stripAnsi(value: string) {
  return value.replace(/\x1b\[[0-9;]*[a-zA-Z]/g, "").replace(/\[\?25[lh]/g, "");
}

export async function POST(request: Request) {
  const config = getExecutionConfig();
  if (!config) {
    return NextResponse.json(
      {
        error:
          "Remote attack execution is not configured. Set EXECUTION_BRIDGE_HOST, EXECUTION_BRIDGE_USER, WINRM_TARGET_HOST, WINRM_TARGET_USER, and WINRM_TARGET_PASSWORD."
      },
      { status: 400 }
    );
  }

  let raw: unknown;
  try {
    raw = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const body = raw as Record<string, unknown>;
  const technique = body.technique;
  const testNumber = body.test_number;

  if (typeof technique !== "string" || !TECHNIQUE_RE.test(technique)) {
    return NextResponse.json({ error: "Invalid or missing technique" }, { status: 400 });
  }

  if (typeof testNumber !== "number" || !Number.isInteger(testNumber) || testNumber < 1) {
    return NextResponse.json({ error: "Invalid or missing test_number" }, { status: 400 });
  }

  const runId = `${Date.now()}`;
  const runMarker = `ATOMIC_RUN_${runId}`;
  const bridgeScript = buildBridgeScript(config, technique, testNumber, runMarker);
  const encoder = new TextEncoder();
  let proc: ChildProcess | null = null;

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      proc = spawn(
        "ssh",
        [...SSH_FLAGS, `${config.bridgeUser}@${config.bridgeHost}`, bridgeScript],
        {
          timeout: 120_000
        }
      );

      let buffer = "";

      function flush(chunk: string) {
        buffer += stripAnsi(chunk);
        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop() ?? "";
        for (const line of lines) {
          controller.enqueue(encoder.encode(line + "\n"));
        }
      }

      proc.stdout?.on("data", (chunk: Buffer) => flush(chunk.toString("utf8")));
      proc.stderr?.on("data", (chunk: Buffer) => flush("[stderr] " + chunk.toString("utf8")));

      proc.on("close", (code) => {
        if (buffer.trim()) {
          controller.enqueue(encoder.encode(buffer + "\n"));
        }
        controller.enqueue(encoder.encode(`[EXIT:${code ?? "null"}]\n`));
        controller.close();
      });

      proc.on("error", (error: Error) => {
        controller.enqueue(encoder.encode(`[ERROR: ${error.message}]\n`));
        controller.close();
      });
    },
    cancel() {
      proc?.kill();
    }
  });

  return new Response(stream, {
    headers: {
      "Cache-Control": "no-cache, no-store",
      "Content-Type": "text/plain; charset=utf-8",
      "X-Accel-Buffering": "no",
      "X-Atomic-Run-Id": runId,
      "X-Atomic-Run-Marker": runMarker
    }
  });
}
