import { readFile } from "fs/promises";
import { join } from "path";

import { HomePageClient } from "@/app/home-page-client";
import { AtomicApiTest } from "@/lib/types";

const CACHE_FILE_PATH = join(process.cwd(), ".cache", "atomic-tests-cache.json");

type AtomicCacheFile = {
  cachedAt?: number;
  payload?: {
    tests?: Record<string, AtomicApiTest[]>;
  };
};

async function readInitialAtomicTests() {
  try {
    const raw = await readFile(CACHE_FILE_PATH, "utf8");
    const parsed = JSON.parse(raw) as AtomicCacheFile;
    return parsed.payload?.tests ?? {};
  } catch {
    return {};
  }
}

export default async function Page() {
  const initialTestsByTechnique = await readInitialAtomicTests();

  return <HomePageClient initialTestsByTechnique={initialTestsByTechnique} />;
}
