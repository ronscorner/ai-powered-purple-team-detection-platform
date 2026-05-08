import { NextResponse } from "next/server";

import { seededLogs } from "@/lib/mock-data";

export async function GET() {
  return NextResponse.json({
    logs: seededLogs
  });
}
