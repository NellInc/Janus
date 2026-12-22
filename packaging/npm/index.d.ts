export type BinaryInput = Uint8Array | ArrayBuffer | ArrayBufferView;

export const CAPSULE_FLAG_ZLIB: number;
export const CAPSULE_FLAG_HARDENED: number;

export interface CapsuleV2Input {
  arch: string;
  imageSha256: string;
  pc: bigint | number;
  stepCount: bigint | number;
  ramBaseVa: bigint | number;
  registers: Array<bigint | number>;
  ramBytes: BinaryInput;
  hardened?: boolean;
  metadata?: Record<string, unknown>;
}

export interface CapsuleV2Decoded {
  format: "JNST";
  version: 2;
  arch: string;
  hardened: boolean;
  compressed: boolean;
  stepCount: bigint;
  pc: bigint;
  ramBaseVa: bigint;
  imageSha256: string;
  registers: bigint[];
  metadata: Record<string, unknown>;
  ramBytes: Uint8Array;
  verified: boolean;
}

export interface SourceMapResolution {
  generatedLine: number;
  generatedColumn: number;
  source: string;
  originalLine: number;
  originalColumn: number;
}

export interface JanusWorkerHandle {
  ready: Promise<{ exports: string[] }>;
  call(fn: string, ...args: number[]): Promise<unknown>;
  terminate(): void;
}

export interface WasmAuditResult {
  ok: boolean;
  zeroImports: boolean;
  importCount: number;
  imports: WebAssembly.ModuleImportDescriptor[];
  exportCount: number;
  exports: WebAssembly.ModuleExportDescriptor[];
  byteLength: number;
  sha256: string;
  module: WebAssembly.Module;
}

export interface InstantiatedWasm {
  module: WebAssembly.Module;
  instance: WebAssembly.Instance;
  exports: WebAssembly.Exports;
  sha256: string;
  byteLength: number;
  exportCount: number;
}

export interface BrowserLifterConfig {
  pyodideIndexUrl?: string;
  bundleUrl?: string;
  bundleSha256Url?: string;
}

export interface LiftOptions extends BrowserLifterConfig {
  harden?: boolean;
  strict?: boolean;
  optHotLoops?: boolean;
}

export interface LiftResponse {
  ok: boolean;
  filename?: string;
  format?: string;
  arch?: string;
  sha256?: string;
  lifted?: boolean;
  hardened?: boolean;
  block_count?: number;
  insn_count?: number;
  unsupported_count?: number;
  c_source?: string;
  c_lines?: number;
  decompile_c?: string;
  llvm_ir?: string;
  security_audit?: Record<string, unknown>;
  opt_stats?: Record<string, number>;
  error?: string;
}

export interface DirectWasmResponse {
  ok: boolean;
  filename?: string;
  arch?: string;
  format?: string;
  mode?: string;
  wasm_size?: number;
  wasm_sha256?: string;
  wasm_b64?: string;
  wasmBytes?: Uint8Array;
  error?: string;
}

export interface BrowserLifter {
  init(): Promise<unknown>;
  liftBytes(input: BinaryInput, filename?: string, options?: LiftOptions): Promise<LiftResponse>;
  compileDirectWasm(input: BinaryInput, filename?: string, options?: LiftOptions): Promise<DirectWasmResponse>;
}

export function verifySha256(input: BinaryInput, expectedHex?: string): Promise<string>;
export function encodeCapsuleV2(cap: CapsuleV2Input): Promise<Uint8Array>;
export function parseCapsuleV2(
  input: BinaryInput,
  options?: { expectedImageSha256?: string }
): Promise<CapsuleV2Decoded>;
export function resolveSourceMapLine(
  sourceMapObj: string | { mappings: string; sources?: string[] },
  generatedLine1Based: number
): SourceMapResolution | null;
export function auditWasmZeroImports(input: BinaryInput): Promise<WasmAuditResult>;
export function instantiateZeroImportWasm(
  input: BinaryInput,
  options?: { expectedSha256?: string }
): Promise<InstantiatedWasm>;
export function loadVerifiedWasm(
  url: string,
  expectedSha256?: string,
  fetchInit?: RequestInit
): Promise<InstantiatedWasm>;
export function createJanusWorker(wasmBytes: BinaryInput): JanusWorkerHandle;
export function createBrowserLifter(config?: BrowserLifterConfig): BrowserLifter;
export function liftBytes(input: BinaryInput, filename?: string, options?: LiftOptions): Promise<LiftResponse>;
export function compileDirectWasm(
  input: BinaryInput,
  filename?: string,
  options?: LiftOptions
): Promise<DirectWasmResponse>;
