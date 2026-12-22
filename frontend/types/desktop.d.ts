/**
 * Narrow, typed API exposed by the Electron preload script via contextBridge.
 * Undefined when running as a normal web application in a browser.
 */
export interface DesktopAgentStatus {
  state: "idle" | "starting" | "ready" | "error" | "stopped";
  message: string;
  transport: "not-started" | "utility-process" | "node-child";
}

export interface DesktopAppInfo {
  name: string;
  version: string;
  platform: string;
  isPackaged: boolean;
  electronVersion: string;
}

export interface SelectedScanFileInfo {
  selectionId: string;
  filename: string;
  fileSize: number;
  extension: string;
  fileType: string;
  warnings: string[];
}

export interface SelectScanFileResponse {
  canceled: boolean;
  error?: string;
  selection?: SelectedScanFileInfo;
}

export type LocalScanAssessment =
  | "no_suspicious_indicators"
  | "suspicious_detected"
  | "analysis_incomplete"
  | "unsupported_or_invalid";

export type ThreatDetectionStatus =
  | "no_suspicious_indicators"
  | "suspicious"
  | "known_malware_detected"
  | "potentially_unwanted"
  | "dual_use"
  | "unknown"
  | "incomplete";

export interface ThreatEvidenceItem {
  id: string;
  correlatedGroup: string;
  signal: string;
  strength: "weak" | "moderate" | "strong" | "corroborated";
  rawPoints: number;
  appliedPoints: number;
  description: string;
}

export type SignatureCryptographicStatus =
  | "not_signed"
  | "valid"
  | "invalid_or_modified"
  | "incomplete"
  | "error";

export type SignatureTrustStatus =
  | "not_applicable"
  | "trusted"
  | "expired"
  | "untrusted_chain"
  | "revoked"
  | "unknown"
  | "incomplete";

export type SignatureRevocationStatus =
  | "not_checked_disabled"
  | "cache_checked_valid"
  | "revoked"
  | "unavailable"
  | "not_applicable";

export type SignatureTimestampStatus =
  | "absent"
  | "present_valid"
  | "present_invalid"
  | "present_unverified";

export interface AuthenticodeSignatureAssessment {
  signaturePresent: boolean;
  cryptographicStatus: SignatureCryptographicStatus;
  trustStatus: SignatureTrustStatus;
  publisherName: string | null;
  certificateSubject: string | null;
  certificateIssuer: string | null;
  certificateThumbprint: string | null;
  validFrom: string | null;
  validTo: string | null;
  timestampPresent: boolean;
  timestampStatus: SignatureTimestampStatus;
  revocationStatus: SignatureRevocationStatus;
  verificationMethod: "winverifytrust-cryptquery-v1" | "unavailable";
  verificationErrors: string[];
  warnings: string[];
}

export interface ThreatAssessmentV2 {
  engineVersion: "evidence-v2";
  detectionStatus: ThreatDetectionStatus;
  softwareCategory: string;
  malwareClass: string | null;
  displayClassification: string;
  riskScore: number;
  confidence: number;
  confidenceLevel?: "low" | "moderate" | "high";
  confidenceType: "estimated_heuristic";
  confidenceNote: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  summary: string;
  classificationRationale?: string;
  contradictorySignals?: string[];
  evidence: ThreatEvidenceItem[];
}

export interface LocalScanReport {
  scanId: string;
  requestId: string;
  status: "completed" | "rejected" | "failed";
  assessment: LocalScanAssessment;
  assessmentSummary: string;
  startedAt: string;
  completedAt: string;
  file: {
    filename: string;
    fileSize: number;
    extension: string;
    fileType: string;
  };
  hashes?: {
    md5: string;
    sha1: string;
    sha256: string;
  };
  pe?: {
    architecture: string;
    machineType: string;
    is64Bit: boolean;
    entryPoint: string;
    imageBase: string;
    subsystem: string;
    compileTime: string | null;
    numberOfSections: number;
    entropy: number;
    isPacked: boolean;
    hasExports: boolean;
    suspiciousScore: number;
    isSuspicious: boolean;
    parserVersion: string;
    sections: Array<{
      name: string;
      virtualSize: number;
      rawSize: number;
      entropy: number;
      characteristics: string;
      isExecutable: boolean;
      isWritable: boolean;
    }>;
    imports: Array<{
      dllName: string;
      functionName: string;
      isOrdinal?: boolean;
      isSuspicious: number;
    }>;
  };
  indicators: Array<{
    type: string;
    severity: "low" | "medium" | "high" | "critical";
    description: string;
  }>;
  mlInference?: {
    available: boolean;
    engineType: string;
    isTrainedModel: boolean;
    explainabilityMethod: string;
    predictedFamily: string;
    confidence: number;
    probabilities: Record<string, number>;
    attributions: Array<{
      feature: string;
      label: string;
      value: string;
      impact: number;
      direction: "malicious" | "benign";
      description: string;
    }>;
    featureVector: Record<string, unknown>;
  };
  warnings: string[];
  errors: string[];
  tempFileCleaned: boolean;
  signatureAssessment?: AuthenticodeSignatureAssessment;
  threatAssessmentV2?: ThreatAssessmentV2;
}

export interface MonitoredFolder {
  id: string;
  path: string;
  enabled: boolean;
  addedAt: string;
  available: boolean;
  lastError?: string;
}

export interface DetectionHistoryEntry {
  id: string;
  source: "automatic" | "manual";
  filePath: string;
  scannedAt: string;
  report: LocalScanReport;
}

export interface InAppAlert {
  id: string;
  kind: "detection" | "warning" | "error";
  title: string;
  body: string;
  createdAt: string;
  nativeDelivered: boolean;
  deliveryError?: string;
}

export interface MonitoringStateSnapshot {
  enabled: boolean;
  paused: boolean;
  running: boolean;
  notificationsEnabled: boolean;
  notificationsSupported: boolean;
  folders: MonitoredFolder[];
  queueLength: number;
  activeScans: number;
  completedScans: number;
  suspiciousCount: number;
  history: DetectionHistoryEntry[];
  warnings: string[];
  alerts: InAppAlert[];
}

export interface AddFolderResponse {
  canceled: boolean;
  ok?: boolean;
  error?: string;
  folder?: MonitoredFolder;
  state?: MonitoringStateSnapshot;
}

export type QuarantineStatus = "quarantined" | "restoring" | "restored" | "deleted";

export interface QuarantineEntry {
  id: string;
  storedFilename: string;
  originalFilename: string;
  originalPath: string;
  quarantinedAt: string;
  fileSize: number;
  sha256: string;
  classification: string;
  detectionStatus: string;
  riskScore: number;
  evidenceSummary: string[];
  status: QuarantineStatus;
  restoredAt?: string;
  restoredToPath?: string;
  deletedAt?: string;
  lastError?: string;
}

export interface QuarantineActionResponse {
  canceled?: boolean;
  ok: boolean;
  error?: string;
  conflict?: boolean;
  entry?: QuarantineEntry;
  restoredPath?: string;
  entries: QuarantineEntry[];
}

export interface PeGuardianDesktopAPI {
  getAppInfo: () => Promise<DesktopAppInfo>;
  getAgentStatus: () => Promise<DesktopAgentStatus>;
  restartAgent: () => Promise<DesktopAgentStatus>;
  selectScanFile: () => Promise<SelectScanFileResponse>;
  startLocalScan: (selectionId: string) => Promise<LocalScanReport>;
  getMonitoringState: () => Promise<MonitoringStateSnapshot>;
  addMonitoredFolder: () => Promise<AddFolderResponse>;
  removeMonitoredFolder: (folderId: string) => Promise<MonitoringStateSnapshot>;
  setFolderEnabled: (folderId: string, enabled: boolean) => Promise<MonitoringStateSnapshot>;
  setMonitoringAction: (
    action: "start" | "pause" | "resume" | "stop"
  ) => Promise<MonitoringStateSnapshot>;
  setNotificationsEnabled: (enabled: boolean) => Promise<MonitoringStateSnapshot>;
  clearDetectionHistory: () => Promise<MonitoringStateSnapshot>;
  listQuarantine: () => Promise<QuarantineEntry[]>;
  quarantineFromSelection: (selectionId: string) => Promise<QuarantineActionResponse>;
  quarantineFromHistory: (historyId: string) => Promise<QuarantineActionResponse>;
  restoreQuarantineItem: (entryId: string) => Promise<QuarantineActionResponse>;
  deleteQuarantineItem: (entryId: string) => Promise<QuarantineActionResponse>;
  openExternalSafe: (url: string) => Promise<{ allowed: boolean; reason?: string }>;
}

declare global {
  interface Window {
    peGuardianDesktop?: PeGuardianDesktopAPI;
  }
}

export {};
