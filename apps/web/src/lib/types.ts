/** Response shapes of /api/v1, as the API routes return them (apps/api/src/routes). */
import type { FindingState, ScanState, Severity } from "@garnetops/core";
import type { AiError, TriageResult } from "@garnetops/core/ai";
import type { AiProvider } from "@garnetops/core/ai-providers";
import type { Grade, GradeRule } from "@garnetops/core/grades";
import type { ImagePresence, PresenceCaveat, PresenceUnknown } from "@garnetops/core/image-presence";
import type { TrendSeverity } from "./trend.ts";

export type { FindingState, Grade, GradeRule, ScanState, Severity };
export type SeverityCounts = Partial<Record<Severity, number>>;

export interface Page<T> {
  items: T[];
  total: number;
  pageSize: number;
  next: string | null;
  prev: string | null;
}

export interface Overview {
  open: SeverityCounts;
  states: Partial<Record<FindingState, number>>;
  knownExploitedOpen: number;
  fixableOpen: number;
  /** Open findings with a fixed version, per severity. */
  fixableBySeverity: SeverityCounts;
  repositories: {
    total: number;
    blocked: number;
    attention: number;
    never_scanned: number;
    /** The latest successful scan of the repositories the viewer sees, or null. */
    last_scan_at: string | null;
  };
  fixFirst: {
    id: string;
    severity: Severity;
    packageName: string;
    packageVersion: string;
    packageType: string;
    vulnerabilityId: string;
    repositoryId: string;
    repositoryName: string;
    fixedIn: string[] | null;
    knownExploited: boolean;
  }[];
  recentScans: {
    id: string;
    state: ScanState;
    repositoryId: string;
    repositoryName: string;
    newFindings: number | null;
    resolvedFindings: number | null;
    finishedAt: string | null;
    createdAt: string;
    error: string | null;
  }[];
  /** Open findings per calendar day in `timeZone`. */
  trend: { timeZone: string; days: { day: string; severity: Severity; n: number }[] };
  /** The vulnerability database and scanners of the latest successful scan; null before the first one. */
  vulnerabilityData: {
    builtAt: string | null;
    scannerVersions: Record<string, string> | null;
    scannedAt: string | null;
  } | null;
  /** Advisory sources behind the findings so far, e.g. ["debian", "github", "nvd"]. */
  vulnerabilitySources: string[];
  /** Recent scans, gate checks and organisation events every member may see, newest first. */
  activity: ActivityItem[];
  /** The top statement: the worst open severity, where it comes from and what fixes it. */
  headline: Headline;
  /** "Fix first": open findings grouped by the upgrade that closes them, in the order to fix them. */
  remedies: RemedyRow[];
  remedySummary: { upgrades: number; closes: number; open: number };
  generatedAt: string;
}

/** The fix proposals that carry out an upgrade: how many, and which one when there is exactly one. */
export interface ProposalRef {
  count: number;
  key: string | null;
  repositoryId: string | null;
}

export interface Headline {
  level: "critical" | "high" | "none";
  count: number;
  repositories: number;
  package: { name: string; version: string } | null;
  packages: number;
  oneUpgrade: {
    remedyKey: string;
    packageName: string;
    fromVersion: string;
    toVersion: string;
    proposals: ProposalRef;
  } | null;
  fixable: number;
  upgrades: number;
  knownExploited: number;
  /** False until one of the viewer's repositories was scanned. */
  scanned: boolean;
}

export interface RemedyRow {
  key: string;
  packageType: string;
  packageName: string;
  ecosystem: string | null;
  fromVersion: string;
  /** Null when no fixed version in the installed major release is known. */
  toVersion: string | null;
  /** The upgrade closes every open finding of the package at this version; false: no single fix. */
  complete: boolean;
  /** Without a single fix: the later major version that would close everything, if known. */
  laterVersion: string | null;
  closes: {
    total: number;
    bySeverity: SeverityCounts;
    knownExploited: number;
    vulnerabilityIds: string[];
  };
  remainingVulnerabilityIds: string[];
  findings: number;
  knownExploited: number;
  repositoryCount: number;
  repositories: { id: string; name: string }[];
  proposals: ProposalRef;
}

export interface ActivityItem {
  /** "scan", "gate", "schedule.run" for a nightly scan, or an audit action such as "repository.created". */
  kind: string;
  at: string;
  actorName: string | null;
  subject: string | null;
  count: number | null;
  /** Scans and gate runs: the repository, the scan state or gate result, the trigger and the changes. */
  id?: string;
  repositoryId?: string | null;
  status?: string | null;
  trigger?: string | null;
  added?: number | null;
  resolved?: number | null;
}

/**
 * The grade of a repository or server (ADR 0018), display only. `grade` is null before the
 * first successful scan or inventory. `gradeStale`: the latest scan failed, the grade is that
 * of the last successful one.
 */
export interface GradeFields {
  grade: Grade | null;
  gradeReason: { rule: GradeRule; count: number; example: string | null } | null;
  gradeStale: boolean;
}

export interface RepositoryRow extends GradeFields {
  id: string;
  name: string;
  url: string;
  branch: string | null;
  authKind: "none" | "https-token" | "ssh-deploy-key" | "connection";
  /** Who sees it (ADR 0030): the organisation, or only the person who added it from their connected account. */
  visibility: "organization" | "private";
  /** The caller added it (and owns its credential). */
  mine: boolean;
  /** Private, and its owner asked owners and admins to share it. */
  shareRequested: boolean;
  /** Set aside (ADR 0043): since when and why; null while active. */
  inactive: { since: string; reason: string | null } | null;
  /** OpenSSH public key of the generated deploy key, for SSH repositories. */
  deployPublicKey: string | null;
  /** Host keys pinned on the first SSH contact, with the fingerprints ssh shows. */
  sshHostKeys: { pinnedAt: string; keys: { host: string; type: string; fingerprint: string }[] } | null;
  lastScanAt: string | null;
  lastScan: { id: string; state: ScanState; finishedAt: string | null; error: string | null } | null;
  open: SeverityCounts;
  /** Scanners of the last successful scan, e.g. ["grype", "syft"]. */
  scanners: string[];
  /** Open findings at the end of each of the last 14 days in the viewer's zone, oldest first. */
  trend: number[];
}

export interface FindingRow {
  id: string;
  severity: Severity;
  state: FindingState;
  packageName: string;
  packageVersion: string;
  packageType: string;
  fixedIn: string[] | null;
  vulnerabilityId: string;
  knownExploited: boolean;
  cvssScore: number | null;
  /** Probability of exploitation in the next 30 days (FIRST EPSS), 0 to 1. */
  epss: number | null;
  /** When the advisory was published. */
  publishedAt: string | null;
  repositoryId: string;
  repositoryName: string;
  firstSeenAt: string;
  lastSeenAt: string;
  /** Whether the package is in a running image built from the repository (ADR 0054); null without an answer. */
  image: ImagePresence | null;
  /** The model's finished suggestion about the finding (ADR 0055), or null. A suggestion, never a state. */
  ai: AiVerdict | null;
}

export interface FindingDetail {
  id: string;
  severity: Severity;
  state: FindingState;
  packageName: string;
  packageVersion: string;
  packageType: string;
  packagePurl: string | null;
  fixedIn: string[] | null;
  fixState: string | null;
  locations: string[] | null;
  acceptedReason: string | null;
  acceptedUntil: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  resolvedAt: string | null;
  vulnerability: {
    id: string;
    description: string | null;
    cvssScore: number | null;
    cvssVector: string | null;
    urls: string[] | null;
    aliases: string[] | null;
    knownExploited: boolean;
    epss: number | null;
    publishedAt: string | null;
    modifiedAt: string | null;
  };
  repository: { id: string; name: string; url: string };
  /** The same finding (vulnerability and package) in other repositories the viewer sees, not resolved. */
  alsoIn: {
    id: string;
    repositoryId: string;
    repositoryName: string;
    packageVersion: string;
    state: FindingState;
  }[];
  /** The fix proposal that closes it, when there is one. */
  fixProposal: { key: string; repositoryId: string; targetVersion: string } | null;
  /** Whether the package is in a running image built from the repository (ADR 0054), and the containers that says. */
  image: {
    state: ImagePresence | null;
    reason: PresenceUnknown | null;
    caveat: PresenceCaveat | null;
    containers: {
      hostId: string;
      hostName: string;
      name: string;
      imageRef: string;
      read: boolean;
      version: string | null;
    }[];
  };
}

/** `GET /repositories/:id`: one repository with its latest scan and finding counts. */
export interface RepositoryDetail extends Omit<RepositoryRow, "lastScan" | "scanners" | "trend"> {
  createdAt: string;
  lastScan: { id: string; state: ScanState; finishedAt: string | null; error: string | null } | null;
  states: Partial<Record<FindingState, number>>;
  writeAccess: WriteAccess;
}

/* Fix proposals and fix pull requests (ADR 0014) */

export type ForgeKind = "github" | "gitea" | "forgejo";
export type FixPrState = "queued" | "running" | "open" | "merged" | "closed" | "failed";

export interface WriteAccess {
  /** The repository address names an owner and a repository on a host. */
  supported: boolean;
  suggested: { forgeKind: ForgeKind | null; apiBaseUrl: string | null } | null;
  enabled: boolean;
  access: {
    forgeKind: ForgeKind;
    apiBaseUrl: string;
    enabledAt: string;
    enabledBy: string | null;
    status: "unchecked" | "ok" | "failed";
    statusReason: string | null;
    /** "broad-token": the forge says the token reaches more than this repository. */
    warning: string | null;
    checkedAt: string | null;
  } | null;
}

export interface FixPrSummary {
  id: string;
  state: FixPrState;
  reason: string | null;
  number: number | null;
  url: string | null;
  from: string;
  to: string;
  branch: string | null;
  requestedBy: string | null;
  /** "connection": opened in the requester's own name (ADR 0039). */
  via: "repository" | "connection";
  createdAt: string;
  openedAt: string | null;
  closedAt: string | null;
  lastCheckedAt: string | null;
}

export interface FixProposalRow {
  key: string;
  repositoryId: string;
  repositoryName: string;
  ecosystem: "npm" | "pypi" | "go" | "cargo" | "composer" | null;
  packageType: string;
  packageName: string;
  installedVersion: string;
  targetVersion: string | null;
  majorUpgrade: boolean;
  severity: Severity;
  vulnerabilityIds: string[];
  unresolvedIds: string[];
  findingIds: string[];
  manifestPath: string | null;
  dependency: "direct" | "transitive" | "unknown";
  section: string | null;
  dev: boolean;
  currentSpec: string | null;
  newSpec: string | null;
  action: "edit" | "manual";
  reason: string | null;
  writeAccess: "off" | "on" | "failed";
  /** The branch a pull request would use. */
  branch: string | null;
  creatable: boolean;
  /** The viewer's own connected account that can open this pull request in their name (ADR 0039). */
  connection: { id: string; forgeKind: ForgeKind; accountLogin: string | null } | null;
  creatableViaConnection: boolean;
  pr: FixPrSummary | null;
  aiSuggestion: {
    findingId: string;
    summary: string;
    recommendation: string;
    confidence: "low" | "medium" | "high";
    upgradeTo: string | null;
  } | null;
}

export interface FixProposalPage extends Page<FixProposalRow> {
  counts: { all: number; edit: number; manual: number };
}

export interface FixPrRow extends FixPrSummary {
  repositoryId: string;
  repositoryName: string;
  ecosystem: string;
  packageName: string;
  manifestPath: string;
  majorUpgrade: boolean;
  severity: Severity;
  vulnerabilityIds: string[];
}

export interface ScanRow {
  id: string;
  state: ScanState;
  trigger: "manual" | "schedule" | "webhook";
  branch: string | null;
  commitSha: string | null;
  packageCount: number | null;
  newFindings: number | null;
  resolvedFindings: number | null;
  scannerVersions: Record<string, string> | null;
  error: string | null;
  startedAt: string | null;
  finishedAt: string | null;
  createdAt: string;
}

/** A resolved finding and the package version the repository has now (empty: removed). */
export interface PatchRow {
  id: string;
  resolvedAt: string;
  severity: Severity;
  vulnerabilityId: string;
  packageName: string;
  packageType: string;
  version: string;
  fixedIn: string[] | null;
  firstSeenAt: string;
  currentVersions: string[];
}

export type GateMode = "off" | "report" | "block";
export type GateResult = "passed" | "notes" | "blocked";
export type GateMatches = Record<string, { count: number; mode: GateMode }>;

export interface GateRuleState {
  rule:
    | "critical-fixable"
    | "known-exploited"
    | "high-fixable"
    | "license-denied"
    | "secret-found"
    | "deprecated-package";
  mode: GateMode;
  defaultMode: GateMode;
  deniedLicenses?: string[];
  updatedAt: string | null;
}

export interface GateRunRow {
  id: string;
  createdAt: string;
  result: GateResult;
  matches: GateMatches;
  repositoryId: string;
  repositoryName: string;
  scanId: string;
  trigger: "manual" | "schedule" | "webhook" | "ci";
  ref: string | null;
  branch: string | null;
  commitSha: string | null;
  startedAt: string | null;
  finishedAt: string | null;
}

export interface GateTokenRow {
  id: string;
  label: string;
  prefix: string;
  createdAt: string;
  lastUsedAt: string | null;
  createdBy: string | null;
}

/* AI triage (ADR 0013) */

export type { AiError, TriageResult };
export type AiScope = "private" | "external" | "unknown";

export type AiSettings =
  | { configured: false }
  | {
      configured: true;
      enabled: boolean;
      baseUrl: string;
      /** The hosted service behind the address when it is one known by name (ADR 0055). */
      provider: AiProvider | null;
      model: string;
      hasApiKey: boolean;
      maxTokens: number;
      temperature: number;
      timeoutSeconds: number;
      maxConcurrent: number;
      scope: AiScope;
      insecureTransport: boolean;
      externalAcknowledged: boolean;
      externalAckAt: string | null;
      updatedAt: string;
    };

export interface AiProbe {
  status: "pending" | "done";
  kind: "models" | "test";
  result: {
    ok: boolean;
    error?: AiError;
    /** The HTTP status behind a failure, when the server answered at all. A number, never a body. */
    status?: number | null;
    models?: string[];
    latencyMs?: number;
    replyChars?: number;
    scope?: AiScope;
  } | null;
}

/** `GET /ai/summary` (ADR 0055): AI triage at a glance, for the overview and for lists. */
export interface AiSummary {
  state: "not-configured" | "disabled" | "ready";
  model?: string;
  /** The hosted service behind the model when it is one known by name, else null: the customer's own server. */
  provider?: AiProvider | null;
  scope?: AiScope;
  insecureTransport?: boolean;
  canAsk: boolean;
  /** Open critical and high findings: all, with a finished suggestion, and never asked about. */
  serious: { open: number; triaged: number; notAsked: number };
  verdicts: { likely: number; unlikely: number; unknown: number };
  /** Findings to ask about next, the worst first. */
  next: string[];
  latest: (AiVerdict & {
    findingId: string;
    vulnerabilityId: string;
    severity: Severity;
    packageName: string;
    packageVersion: string;
    repositoryId: string;
    repositoryName: string;
    /** The start of the model's own summary: text, never markup. */
    summary: string;
    at: string;
  })[];
}

/** What the model suggested about a finding, as lists show it. */
export interface AiVerdict {
  exploitability: "likely" | "unlikely" | "unknown";
  reachable: "yes" | "no" | "unknown";
  confidence: "low" | "medium" | "high";
}

export type AiMessageStatus = "pending" | "streaming" | "complete" | "stopped" | "failed";

export interface AiMessage {
  id: string;
  role: "user" | "assistant";
  kind: "triage" | "chat";
  status: AiMessageStatus;
  content: string;
  structured: TriageResult | null;
  error: AiError | null;
  model: string | null;
  promptTokens: number | null;
  completionTokens: number | null;
  latencyMs: number | null;
  createdAt: string;
  /** The name of the person who asked (user messages only). */
  author: string | null;
  /** The answer was taken over as a note on the finding. */
  noted: boolean;
}

export interface AiThread {
  state: "not-configured" | "disabled" | "ready";
  model?: string;
  provider?: AiProvider | null;
  scope?: AiScope;
  insecureTransport?: boolean;
  canAsk: boolean;
  threadId: string | null;
  messages: AiMessage[];
}

export interface FindingNote {
  id: string;
  body: string;
  source: "manual" | "ai";
  meta: { exploitability?: string; reachable?: string; confidence?: string; upgradeTo?: string } | null;
  createdAt: string;
  author: string | null;
}

/** GET /statistics (apps/api/src/routes/statistics.ts, packages/db/src/statistics.ts). */
export interface StatisticsBucket {
  start: string;
  end: string;
  open: SeverityCounts;
  opened: SeverityCounts;
  resolved: SeverityCounts;
  gates: { passed: number; notes: number; blocked: number };
}

export interface StatisticsRanking {
  open: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface Statistics {
  range: { days: number; from: string; to: string; timeZone: string; granularity: "day" | "week" };
  buckets: StatisticsBucket[];
  totals: {
    opened: number;
    resolved: number;
    previous: { opened: number; resolved: number };
    gates: { passed: number; notes: number; blocked: number };
    scans: { succeeded: number; failed: number };
    fixPrs: { opened: number; merged: number };
  };
  timeToFix: { severity: Severity; resolved: number; medianDays: number | null }[];
  repositories: ({ id: string; name: string } & StatisticsRanking)[];
  packages: ({ name: string; type: string; repositories: number } & StatisticsRanking)[];
  oldest: {
    id: string;
    severity: Severity;
    vulnerabilityId: string;
    packageName: string;
    packageVersion: string;
    repositoryId: string;
    repositoryName: string;
    firstSeenAt: string;
  }[];
  /** How long the open findings have been open, by severity (every severity has a row). */
  openAge: { severity: TrendSeverity; week: number; month: number; quarter: number; older: number }[];
  generatedAt: string;
}

/* Personal forge connections (ADR 0030) */

export interface ForgeConnection {
  id: string;
  forgeKind: ForgeKind;
  webBaseUrl: string;
  /** A pasted token, or signed in with the forge's own login (ADR 0031). */
  authMethod: "token" | "sign-in";
  apiBaseUrl: string;
  accountLogin: string | null;
  state: "unchecked" | "ok" | "failed";
  /** A short code such as "token-rejected" when the last check failed. */
  problem: string | null;
  broadToken: boolean;
  truncated: boolean;
  lastCheckedAt: string | null;
  createdAt: string;
  repositories: number;
  /** Fix pull requests in the owner's name through this connection (ADR 0039). */
  pullRequests: boolean;
  pullRequestsAt: string | null;
  /** A Gitea/Forgejo sign-in that was authorised with write access. */
  writeScope: boolean;
  /** A Gitea/Forgejo sign-in has to sign in again with write access before pull requests can be switched on. */
  needsWriteSignIn: boolean;
}

export interface ConnectionRepository {
  forgeId: string;
  fullName: string;
  description: string | null;
  private: boolean;
  archived: boolean;
  defaultBranch: string | null;
  /** Already monitored: visible to the caller (with its id), or privately by someone else. */
  added: { repositoryId: string } | { elsewhere: true } | null;
}

export interface ShareRequest {
  id: string;
  name: string;
  requestedAt: string;
  requestedBy: string | null;
}

/* Signing in to forges (ADR 0031) */

export interface ForgeApp {
  id: string;
  forgeKind: ForgeKind;
  webBaseUrl: string;
  apiBaseUrl: string;
  clientId: string;
  hasSecret: boolean;
  flow: "device" | "code";
  createdAt: string;
}

export interface AvailableForgeApp {
  id: string;
  forgeKind: ForgeKind;
  webBaseUrl: string;
  flow: "device" | "code";
}

export interface ForgeSignIn {
  id: string;
  flow: "device" | "code";
  state: "starting" | "waiting" | "exchanging" | "done" | "failed";
  userCode: string | null;
  verificationUri: string | null;
  expiresAt: string;
  problem: string | null;
  connectionId: string | null;
}

/* Open pull requests (ADR 0032) */

export interface PullRequestRow {
  id: string;
  repositoryId: string;
  repositoryName: string;
  number: number;
  title: string;
  author: string | null;
  url: string;
  headRef: string | null;
  headSha: string;
  baseRef: string | null;
  draft: boolean;
  openedAt: string | null;
  updatedAt: string | null;
  gate: { result: GateResult; scanId: string; at: string } | null;
  checking: boolean;
}

export interface PullRequestSource {
  id: string;
  name: string;
  checkedAt: string | null;
  problem: string | null;
  open: number;
}
