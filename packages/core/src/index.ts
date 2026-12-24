export { AgentTrap, createAgentTrap, consoleJsonSink } from './engine.js';
export type { AgentTrapDeps, CanaryLookupResult } from './engine.js';
export {
  configSchema,
  parseConfig,
  applyEnvOverrides,
  PERSONAS,
  INJECTION_KINDS,
  MAX_DELAY_MS,
} from './config.js';
export type {
  AgentTrapConfig,
  AgentTrapConfigInput,
  PersonaName,
  InjectionKind,
} from './config.js';
export {
  CANARY_KINDS,
  CREDENTIAL_KINDS,
  deriveTag,
  encodeCore,
  decodeCore,
  scanForCores,
  formatCanary,
} from './canary.js';
export type { CanaryKind, DecodedCore } from './canary.js';
export { Allowlist, ipInCidr, parseIp, VERIFIED_BOTS } from './allowlist.js';
export type { DnsResolver, AllowDecision } from './allowlist.js';
export {
  PathMatcher,
  compilePattern,
  combinedRegexSource,
  patternsOverlap,
  findCollisions,
  assertNoCollisions,
  RouteCollisionError,
} from './routes.js';
export type { RouteCollision } from './routes.js';
export { scoreSession, timingRhythm, median, coefficientOfVariation } from './scoring.js';
export type { Rhythm } from './scoring.js';
export { MemoryStorage, summarize, newEpoch } from './storage.js';
export { VERSION } from './version.js';
export type { TrapStorage } from './storage.js';
export {
  PERSONA_DEFS,
  COMMON_ENTRY_PATHS,
  COOKIELESS_PROBE_PATH,
  COOKIELESS_ROOT_PATH,
  DECOY_HOST_PATHS,
} from './personas/index.js';
export type { Persona } from './personas/index.js';
export { routePage, robotsLines } from './maze.js';
export { Rng, hash32, hash128, hashHex, pageRng } from './prng.js';
export type * from './types.js';
export type { PageContext, PageResult } from './pages/context.js';
export {
  sharedSiteProfile,
  probeCandidates,
  applyProbe,
  SHARED_SITE_MOUNTS,
  SHARED_SITE_EXCLUDES,
} from './profile.js';
export type { ProbeCandidate } from './profile.js';
export { hmacHex } from './canary.js';
export { SqliteStorage, loadPersistedState, nodeBuiltin, diskUsage } from './node.js';
export type { DiskUsage } from './node.js';
export type { PersistedState } from './node.js';
export { createAdminHandler, authorized, defaultDashboardPath } from './admin/handler.js';
export type { AdminHandler, AdminHandlerOptions } from './admin/handler.js';
export { Metrics } from './admin/metrics.js';
export { DASHBOARD_HEADERS, dashboardAsset, fromBase64 } from './admin/assets.js';
export { bootstrap, publicHostsOf } from './bootstrap.js';
export type { Bootstrapped, BootstrapOptions } from './bootstrap.js';
export {
  classifySession,
  legacyClassification,
  payloadKinds,
  stackOf,
  CATEGORIES,
} from './classify.js';
export type { Classification5, Confidence, CategoryReason } from './classify.js';
