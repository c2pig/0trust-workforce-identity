import { withModule } from '@c2pig/lab-runtime';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { WorkforcePolicies } from '../../src/contracts/workforceContract.ts';

export interface OpaWorkforceInput {
  operation: 'jit_approve' | 'erp_export' | 'break_glass_failover';
  requester: string;
  approver: string;
  policies: WorkforcePolicies;
  auth: {
    authMode: 'STANDING_ADMIN' | 'JIT_JWT' | 'BREAK_GLASS';
    caepRevoked: boolean;
  };
  context: {
    impossibleTravel: boolean;
  };
  quorum: {
    custodian1Signed: boolean;
    custodian2Fido2Verified: boolean;
  };
}

export interface OpaWorkforceDecision {
  allow: boolean;
  http_status: number;
  outcome_code: string;
  violations: string[];
  rule_ids: string[];
  engine: 'opa-wasm';
  query: string;
  policy_sha256: string;
  evaluation_ms: number;
}

interface OpaWasmExports {
  memory?: WebAssembly.Memory;
  opa_eval: (
    reserved: number,
    entrypoint: number,
    data: number,
    input: number,
    inputLen: number,
    heapPtr: number,
    format: number
  ) => number;
  opa_malloc: (size: number) => number;
  opa_free: (ptr: number) => void;
  opa_json_parse: (addr: number, len: number) => number;
  opa_json_dump: (addr: number) => number;
  opa_heap_ptr_get: () => number;
  opa_heap_ptr_set: (ptr: number) => void;
  builtins: () => number;
  entrypoints: () => number;
}

function resolveWasmPath(): string {
  const candidates = [
    resolve(process.cwd(), 'policies/workforce_sod.wasm'),
    resolve(dirname(fileURLToPath(import.meta.url)), '../../policies/workforce_sod.wasm')
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(`OPA_WASM_NOT_FOUND: Checked ${candidates.join(', ')}`);
}

function readCString(memory: WebAssembly.Memory, addr: number): string {
  const buf = new Uint8Array(memory.buffer);
  let end = addr;
  while (end < buf.length && buf[end] !== 0) {
    end++;
  }
  return new TextDecoder().decode(buf.subarray(addr, end));
}

function writeString(
  memory: WebAssembly.Memory,
  exports: OpaWasmExports,
  str: string
): { addr: number; len: number } {
  const encoded = new TextEncoder().encode(str);
  const addr = exports.opa_malloc(encoded.length);
  const buf = new Uint8Array(memory.buffer);
  buf.set(encoded, addr);
  return { addr, len: encoded.length };
}

class LoadedOpaWasmPolicy {
  private readonly memory: WebAssembly.Memory;
  private readonly exports: OpaWasmExports;
  private readonly baseHeapPtr: number;
  private readonly dataAddr: number;
  private readonly entrypointId: number;
  readonly policySha256: string;

  constructor(memory: WebAssembly.Memory, exports: OpaWasmExports, policySha256: string) {
    this.memory = memory;
    this.exports = exports;
    this.policySha256 = policySha256;

    const emptyData = writeString(memory, exports, '{}');
    this.dataAddr = exports.opa_json_parse(emptyData.addr, emptyData.len);
    this.baseHeapPtr = exports.opa_heap_ptr_get();

    const epAddr = exports.entrypoints();
    const epJson = readCString(memory, exports.opa_json_dump(epAddr));
    const entrypoints = JSON.parse(epJson) as Record<string, number>;
    this.entrypointId = entrypoints['zerotrust/workforce/decision'] ?? 0;
  }

  evaluate(input: OpaWorkforceInput): OpaWorkforceDecision {
    const start = performance.now();
    this.exports.opa_heap_ptr_set(this.baseHeapPtr);

    const inputJson = JSON.stringify(input);
    const { addr: inputAddr, len: inputLen } = writeString(this.memory, this.exports, inputJson);
    const heapPtr = this.exports.opa_heap_ptr_get();

    const resultAddr = this.exports.opa_eval(
      0,
      this.entrypointId,
      this.dataAddr,
      inputAddr,
      inputLen,
      heapPtr,
      0
    );

    const resultText = readCString(this.memory, resultAddr);
    const elapsed = Math.max(0.01, Number((performance.now() - start).toFixed(2)));
    const parsed = JSON.parse(resultText) as Array<{
      result?: {
        allow?: boolean;
        http_status?: number;
        outcome_code?: string;
        violations?: string[];
        rule_ids?: string[];
      };
    }>;

    const decision = parsed[0]?.result;
    if (!decision) {
      return {
        allow: false,
        http_status: 403,
        outcome_code: 'OPA_EMPTY_RESULT',
        violations: ['OPA_EMPTY_RESULT'],
        rule_ids: ['SOD-FIN-001', 'ZSP-001', 'CAEP-001', 'QUORUM-001'],
        engine: 'opa-wasm',
        query: 'data.zerotrust.workforce.decision',
        policy_sha256: this.policySha256,
        evaluation_ms: elapsed
      };
    }

    return {
      allow: Boolean(decision.allow),
      http_status: Number(decision.http_status ?? (decision.allow ? 200 : 403)),
      outcome_code: String(decision.outcome_code ?? 'POLICY_DENIED'),
      violations: Array.isArray(decision.violations) ? decision.violations : [],
      rule_ids: Array.isArray(decision.rule_ids)
        ? decision.rule_ids
        : ['SOD-FIN-001', 'ZSP-001', 'CAEP-001', 'QUORUM-001'],
      engine: 'opa-wasm',
      query: 'data.zerotrust.workforce.decision',
      policy_sha256: this.policySha256,
      evaluation_ms: elapsed
    };
  }
}

let cachedPolicyPromise: Promise<LoadedOpaWasmPolicy> | null = null;

async function loadOpaWasmPolicy(): Promise<LoadedOpaWasmPolicy> {
  const wasmPath = resolveWasmPath();
  const wasmBytes = readFileSync(wasmPath);
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(wasmBytes));
  const policySha256 =
    'sha256:' + Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');

  const memory = new WebAssembly.Memory({ initial: 5, maximum: 64 });
  const abortFn = (addr: number) => {
    throw new Error(`OPA_WASM_ABORT at ${addr}`);
  };
  const { instance } = await WebAssembly.instantiate(wasmBytes, {
    env: {
      memory,
      opa_abort: abortFn,
      opa_println: () => {},
      opa_builtin0: () => 0,
      opa_builtin1: () => 0,
      opa_builtin2: () => 0,
      opa_builtin3: () => 0,
      opa_builtin4: () => 0
    }
  });

  const exports = instance.exports as unknown as OpaWasmExports;
  const activeMemory = exports.memory ?? memory;
  return new LoadedOpaWasmPolicy(activeMemory, exports, policySha256);
}

async function evaluateWorkforceOpaWasmInner(
  input: OpaWorkforceInput
): Promise<OpaWorkforceDecision> {
  if (!cachedPolicyPromise) {
    cachedPolicyPromise = loadOpaWasmPolicy();
  }
  const policy = await cachedPolicyPromise;
  return policy.evaluate(input);
}

/** Module-level span for the service map. */
export function evaluateWorkforceOpaWasm(...args: Parameters<typeof evaluateWorkforceOpaWasmInner>) {
  return withModule('policy', () => evaluateWorkforceOpaWasmInner(...args));
}
