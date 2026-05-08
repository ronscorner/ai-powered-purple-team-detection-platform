export type AtomicTest = {
  id: string;
  name: string;
  description: string;
  command: string;
  executor: string;
  telemetry: string[];
};

export type AtomicApiTest = {
  test_number: number;
  name: string;
};

export type AtomicTestsDebug = {
  bridgeHost: string;
  bridgeUser: string;
  targetHost: string;
  targetUser: string;
  attempts: number;
  timeoutMs: number;
  durationMs: number;
  attemptErrors?: Array<{
    attempt: number;
    message: string;
    stderr: null | string;
    stdout: null | string;
  }>;
};

export type AtomicTestsResponse = {
  tests: Record<string, AtomicApiTest[]>;
  raw?: string;
  count?: number;
  source?: string;
  error?: string;
  stderr?: null | string;
  debug?: AtomicTestsDebug;
};

export type Technique = {
  id: string;
  name: string;
  description?: string;
  atomicTests: AtomicTest[];
};

export type AttackCategory = {
  id: string;
  name: string;
  techniques: Technique[];
};

export type MappedTechnique = Technique & {
  atomicApiTests: AtomicApiTest[];
  atomicTestCount: number;
  hasAtomicTests: boolean;
};

export type MappedAttackCategory = {
  availableTechniqueCount: number;
  id: string;
  name: string;
  techniques: MappedTechnique[];
  totalAtomicTestCount: number;
  totalTechniqueCount: number;
};

export type MitreSubTechnique = {
  description: string;
  id: string;
  name: string;
};

export type MitreTechnique = {
  description: string;
  id: string;
  name: string;
  subtechniques: MitreSubTechnique[];
  tacticShortnames: string[];
};

export type MitreTactic = {
  id: string;
  name: string;
  shortname: string;
  techniques: MitreTechnique[];
};

export type MitreMatrixDataset = {
  generated_at: string;
  source: string;
  tactic_count: number;
  tactics: MitreTactic[];
  top_level_technique_count: number;
  total_attack_pattern_count: number;
};

export type DetectionResult = {
  rule: string;
  status: "Detected" | "Investigating" | "Missed";
  confidence: number;
  summary: string;
};

export type DetectionQueryReference = {
  technique_id: string;
  query: string;
  score: number;
  tags: string[];
};

export type AttackProfile = {
  command_lines: string[];
  event_ids: string[];
  file_paths?: string[];
  network_ips?: string[];
  observables: string[];
  processes: string[];
  registry_paths?: string[];
};

export type DetectionQuery = {
  attackProfile: AttackProfile;
  generatedAt: string | null;
  references: DetectionQueryReference[];
  summary: string;
  techniqueId: string;
  testName: string;
  title: string;
  query: string;
};

export type DetectionApiResponse = {
  attack_profile?: AttackProfile;
  detection_query?: string;
  error?: string;
  references?: DetectionQueryReference[];
};

export type TechniqueExecutionStatus = "covered" | "needs_validation";

export type TechniqueExecutionHistoryEntry = {
  status: TechniqueExecutionStatus;
  testName: string;
  timestamp: string;
};

export type TechniqueActivity = {
  coveredTests: string[];
  executedTests: string[];
  history: TechniqueExecutionHistoryEntry[];
  lastExecutedAt: null | string;
};

export type NormalizedObservable = {
  name: null | string;
  value: null | number | string;
  type: null | string;
};

export type NormalizedLogMessage = {
  actor: {
    user: {
      name: null | string;
      uid: null | string;
      type: null | string;
      email_addr: null | string;
    };
  };
  subject: {
    user: {
      name: null | string;
      uid: null | string;
    };
  };
  target: {
    user: {
      name: null | string;
      uid: null | string;
    };
  };
  src_endpoint: {
    ip: null | string;
    port: null | number | string;
    country: null | string;
  };
  dst_endpoint: {
    ip: null | string;
    port: null | number | string;
  };
  client: {
    ip: null | string;
  };
  process: {
    name: null | string;
    parent: {
      name: null | string;
    };
    command_line: null | string;
  };
  application: {
    name: null | string;
  };
  http_request: {
    user_agent: null | string;
  };
  status: null | string;
  status_code: null | number | string;
  status_detail: null | string;
  status_id: null | number | string;
  outcome: {
    result: null | string;
  };
  authentication: {
    requirement: null | string;
    result: null | string;
  };
  mfa: {
    result: null | string;
  };
  device: {
    uid: null | string;
  };
  cloud: {
    provider: null | string;
    region: null | string;
    account: {
      uid: null | string;
    };
    project_uid: null | string;
  };
  resource: {
    name: null | string;
    type: null | string;
  };
  service: {
    name: null | string;
  };
  category_uid: null | number | string;
  category_name: null | string;
  class_uid: null | number | string;
  class_name: null | string;
  type_uid: null | number | string;
  type_name: null | string;
  activity_id: null | number | string;
  activity_name: null | string;
  severity: null | string;
  severity_id: null | number | string;
  observables: NormalizedObservable[];
  raw_data: null | Record<string, unknown> | string;
};

export type LogRecord = {
  id: string;
  timestamp: string;
  message: NormalizedLogMessage;
};

export type LogFieldDistribution = Record<string, Record<string, number>>;

export type LogsApiResponse = {
  logs?: LogRecord[];
  filtered_logs?: LogRecord[];
  reasoning?: string;
  total_logs?: number;
  source?: "marker" | "fallback";
  marker_hits?: number;
  marker_logs?: LogRecord[];
  execution_profile?: {
    processes: string[];
    parents: string[];
    keywords: string[];
  };
  high_signal_logs?: LogRecord[];
  related_logs?: LogRecord[];
  available_fields?: string[];
  field_distribution?: LogFieldDistribution;
  query_language?: "kql";
  error?: string;
};

export type RunTestResponse = {
  executionId: string;
  status: "completed";
  output: string[];
  detectionResults: DetectionResult[];
};
