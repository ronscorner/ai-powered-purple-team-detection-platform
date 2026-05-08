import { NextRequest, NextResponse } from "next/server";

import { buildRunResponse } from "@/lib/mock-data";

export async function POST(request: NextRequest) {
  const body = (await request.json().catch(() => ({}))) as { testId?: string };
  const payload = buildRunResponse(body.testId ?? "");

  return NextResponse.json(payload);
}
