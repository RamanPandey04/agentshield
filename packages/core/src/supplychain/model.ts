import { Buffer } from "node:buffer";
import { inflateRawSync } from "node:zlib";
import type { Finding } from "../types.js";

/**
 * Model-file scanner. Pickle (and PyTorch .pt/.bin/.pth, which are zip archives holding a pickle) can run any Python
 * function on load: a GLOBAL opcode naming `os.system` is all an attacker needs. This walks the pickle opcode stream
 * without executing it and reports every imported callable, flagging the dangerous ones.
 * safetensors / ONNX / GGUF hold no code; their headers are sanity-checked only.
 */
export interface ModelScanResult {
  format: "pickle" | "pytorch-zip" | "safetensors" | "onnx" | "gguf" | "unknown";
  decision: "allow" | "require_approval" | "block";
  findings: Finding[];
  /** module.name of every callable the pickle imports. */
  globals: string[];
}

const DANGEROUS = /^(?:os|posix|nt|subprocess|pty|commands|runpy|socket|shutil|webbrowser|ctypes|importlib|code|pickle|marshal|multiprocessing|asyncio\.subprocess|urllib(?:\.\w+)*|requests|http\.client|ftplib|smtplib|telnetlib)\.|^(?:builtins|__builtin__)\.(?:eval|exec|compile|open|__import__|getattr|setattr|delattr|globals|locals|vars|input|breakpoint)$|^sys\.(?:modules|exit)|^(?:torch\.(?:hub|_C\._jit)|numpy\.(?:load|testing)|pandas\.read_pickle)\b/u;
const SAFE = /^(?:torch\._utils\._rebuild_\w+|torch\.(?:\w+Storage|_tensor\._rebuild_from_type_v2|serialization\._get_layout|device|Size|float\d*|bfloat16|int\d+|uint8|bool|half|double|long|complex\d+|storage\._load_from_bytes|nn\.(?:\w+\.)*\w+|_C\._nn\.\w+|Tensor|dtype)|collections\.(?:OrderedDict|defaultdict|Counter|deque)|builtins\.(?:set|frozenset|bytearray|slice|range|complex|object|dict|list|tuple|int|float|str|bytes|bool|type|NoneType)|__builtin__\.(?:set|frozenset|bytearray|object|complex)|_codecs\.encode|copy_reg\._reconstructor|copyreg\._reconstructor|numpy\.(?:core\.multiarray\.(?:_reconstruct|scalar)|_core\.multiarray\.(?:_reconstruct|scalar)|ndarray|dtype|float\d+|int\d+|uint\d+|bool_)|numpy\.core\.numeric\._frombuffer|sklearn\.\w+(?:\.\w+)*|transformers\.\w+(?:\.\w+)*|argparse\.Namespace|pathlib\.\w*Path|datetime\.\w+|decimal\.Decimal|fractions\.Fraction|enum\.\w+)$/u;

const MAX_OPS = 5_000_000;

function readLine(bytes: Uint8Array, start: number): [string, number] {
  let end = start;
  while (end < bytes.length && bytes[end] !== 0x0a) end += 1;
  return [Buffer.from(bytes.subarray(start, end)).toString("latin1"), end + 1];
}

function u32(bytes: Uint8Array, at: number): number {
  return ((bytes[at] ?? 0) | ((bytes[at + 1] ?? 0) << 8) | ((bytes[at + 2] ?? 0) << 16) | ((bytes[at + 3] ?? 0) << 24)) >>> 0;
}

/** Walk pickle opcodes (protocols 0-5) and return imported globals, without executing anything. */
export function pickleGlobals(bytes: Uint8Array): { globals: string[]; truncated: boolean; error?: string } {
  const globals: string[] = [];
  const strings: string[] = []; // recent string pushes, for STACK_GLOBAL
  let pos = 0;
  let ops = 0;
  let pickles = 0;
  const push = (value: string): void => {
    strings.push(value);
    if (strings.length > 8) strings.shift();
  };
  try {
    while (pos < bytes.length) {
      if (++ops > MAX_OPS) return { globals, truncated: true };
      const op = bytes[pos++] ?? 0;
      switch (op) {
        case 0x63: { // GLOBAL 'c' module\nname\n
          const [module, a] = readLine(bytes, pos);
          const [name, b] = readLine(bytes, a);
          globals.push(`${module}.${name}`);
          pos = b;
          break;
        }
        case 0x69: { // INST 'i' module\nname\n
          const [module, a] = readLine(bytes, pos);
          const [name, b] = readLine(bytes, a);
          globals.push(`${module}.${name}`);
          pos = b;
          break;
        }
        case 0x93: { // STACK_GLOBAL: module and name were the last two pushed strings
          const name = strings.pop();
          const module = strings.pop();
          globals.push(`${module ?? "?"}.${name ?? "?"}`);
          break;
        }
        case 0x8c: { const n = bytes[pos] ?? 0; push(Buffer.from(bytes.subarray(pos + 1, pos + 1 + n)).toString("utf8")); pos += 1 + n; break; } // SHORT_BINUNICODE
        case 0x58: { const n = u32(bytes, pos); push(Buffer.from(bytes.subarray(pos + 4, pos + 4 + n)).toString("utf8")); pos += 4 + n; break; } // BINUNICODE
        case 0x8d: { const n = u32(bytes, pos); pos += 8 + n; break; } // BINUNICODE8 (length is 8 bytes; high half ignored)
        case 0x55: { const n = bytes[pos] ?? 0; push(Buffer.from(bytes.subarray(pos + 1, pos + 1 + n)).toString("latin1")); pos += 1 + n; break; } // SHORT_BINSTRING
        case 0x54: { const n = u32(bytes, pos); push(Buffer.from(bytes.subarray(pos + 4, pos + 4 + n)).toString("latin1")); pos += 4 + n; break; } // BINSTRING
        case 0x43: { const n = bytes[pos] ?? 0; pos += 1 + n; break; } // SHORT_BINBYTES
        case 0x42: { const n = u32(bytes, pos); pos += 4 + n; break; } // BINBYTES
        case 0x8e: case 0x96: { const n = u32(bytes, pos); pos += 8 + n; break; } // BINBYTES8, BYTEARRAY8
        case 0x53: case 0x56: case 0x46: case 0x49: case 0x4c: case 0x50: case 0x67: case 0x70: { // STRING UNICODE FLOAT INT LONG PERSID GET PUT (newline-terminated)
          const [text, next] = readLine(bytes, pos);
          if (op === 0x53 || op === 0x56) push(text.replace(/^['"]|['"]$/gu, ""));
          pos = next;
          break;
        }
        case 0x4b: case 0x71: case 0x68: pos += 1; break; // BININT1 BINPUT BINGET
        case 0x4d: pos += 2; break; // BININT2
        case 0x4a: case 0x72: case 0x6a: pos += 4; break; // BININT LONG_BINPUT LONG_BINGET
        case 0x47: pos += 8; break; // BINFLOAT
        case 0x8a: { const n = bytes[pos] ?? 0; pos += 1 + n; break; } // LONG1
        case 0x8b: { const n = u32(bytes, pos); pos += 4 + n; break; } // LONG4
        case 0x80: pos += 1; break; // PROTO
        case 0x95: pos += 8; break; // FRAME
        case 0x82: pos += 1; break; // EXT1
        case 0x83: pos += 2; break; // EXT2
        case 0x84: pos += 4; break; // EXT4
        case 0x2e: // STOP. Legacy torch.save writes several pickles back to back (magic, protocol, sys info, data).
          pickles += 1;
          if (pickles < 8 && bytes[pos] === 0x80) break;
          return { globals, truncated: false };
        default: break; // single-byte opcodes (MARK, TUPLE, REDUCE, BUILD, SETITEMS, ...)
      }
    }
  } catch (error) {
    return { globals, truncated: true, error: error instanceof Error ? error.message : "parse error" };
  }
  return { globals, truncated: false };
}

/** Minimal zip reader: yields stored or deflated entries whose names end in .pkl (PyTorch archives). */
function zipPickles(bytes: Uint8Array): Array<{ name: string; data: Uint8Array }> {
  const out: Array<{ name: string; data: Uint8Array }> = [];
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65_557); i -= 1) {
    if (u32(bytes, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) return out;
  const count = (bytes[eocd + 10] ?? 0) | ((bytes[eocd + 11] ?? 0) << 8);
  let at = u32(bytes, eocd + 16);
  for (let index = 0; index < Math.min(count, 10_000) && at + 46 <= bytes.length; index += 1) {
    if (u32(bytes, at) !== 0x02014b50) break;
    const method = (bytes[at + 10] ?? 0) | ((bytes[at + 11] ?? 0) << 8);
    const compressed = u32(bytes, at + 20);
    const nameLength = (bytes[at + 28] ?? 0) | ((bytes[at + 29] ?? 0) << 8);
    const extraLength = (bytes[at + 30] ?? 0) | ((bytes[at + 31] ?? 0) << 8);
    const commentLength = (bytes[at + 32] ?? 0) | ((bytes[at + 33] ?? 0) << 8);
    const local = u32(bytes, at + 42);
    const name = Buffer.from(bytes.subarray(at + 46, at + 46 + nameLength)).toString("utf8");
    at += 46 + nameLength + extraLength + commentLength;
    if (!/\.pkl$/iu.test(name) || u32(bytes, local) !== 0x04034b50) continue;
    const localName = (bytes[local + 26] ?? 0) | ((bytes[local + 27] ?? 0) << 8);
    const localExtra = (bytes[local + 28] ?? 0) | ((bytes[local + 29] ?? 0) << 8);
    const start = local + 30 + localName + localExtra;
    const raw = bytes.subarray(start, start + compressed);
    if (method === 0) out.push({ name, data: raw });
    else if (method === 8) out.push({ name, data: inflateRawSync(raw, { maxOutputLength: 512 * 1024 * 1024 }) });
  }
  return out;
}

function classify(globals: readonly string[]): { findings: Finding[]; decision: ModelScanResult["decision"] } {
  const findings: Finding[] = [];
  const unique = [...new Set(globals)];
  const dangerous = unique.filter((name) => DANGEROUS.test(name));
  const unknown = unique.filter((name) => !DANGEROUS.test(name) && !SAFE.test(name));
  for (const name of dangerous) findings.push({ detector: "policy", ruleId: "MODEL_DANGEROUS_GLOBAL", severity: "critical", score: 1, message: `Pickle imports ${name}, which can run code when the model is loaded` });
  if (unknown.length > 0) findings.push({ detector: "policy", ruleId: "MODEL_UNKNOWN_GLOBAL", severity: "medium", score: 0.5, message: `Pickle imports callables outside the known-safe list: ${unknown.slice(0, 10).join(", ")}` });
  return { findings, decision: dangerous.length > 0 ? "block" : unknown.length > 0 ? "require_approval" : "allow" };
}

/** Scan a model file's bytes. `name` is used only to pick the format. */
export function scanModelFile(name: string, bytes: Uint8Array): ModelScanResult {
  const lower = name.toLowerCase();
  if (lower.endsWith(".safetensors")) {
    const headerLength = u32(bytes, 0) + u32(bytes, 4) * 2 ** 32;
    const ok = headerLength > 0 && headerLength < 100_000_000 && headerLength + 8 <= bytes.length && bytes[8] === 0x7b;
    return { format: "safetensors", decision: ok ? "allow" : "require_approval", findings: ok ? [] : [{ detector: "policy", ruleId: "MODEL_MALFORMED", severity: "medium", score: 0.5, message: "safetensors header is malformed" }], globals: [] };
  }
  if (lower.endsWith(".onnx")) return { format: "onnx", decision: "allow", findings: [], globals: [] };
  if (lower.endsWith(".gguf")) {
    const magic = Buffer.from(bytes.subarray(0, 4)).toString("latin1") === "GGUF";
    return { format: "gguf", decision: magic ? "allow" : "require_approval", findings: magic ? [] : [{ detector: "policy", ruleId: "MODEL_MALFORMED", severity: "medium", score: 0.5, message: "GGUF magic bytes missing" }], globals: [] };
  }
  const isZip = u32(bytes, 0) === 0x04034b50;
  if (isZip) {
    const globals = zipPickles(bytes).flatMap((entry) => pickleGlobals(entry.data).globals);
    return { format: "pytorch-zip", globals, ...classify(globals) };
  }
  if (bytes[0] === 0x80 || /\.(?:pkl|pickle|pt|pth|bin|joblib|ckpt)$/u.test(lower)) {
    const parsed = pickleGlobals(bytes);
    const { findings, decision } = classify(parsed.globals);
    if (parsed.truncated) findings.push({ detector: "policy", ruleId: "MODEL_PARSE_INCOMPLETE", severity: "medium", score: 0.5, message: "The pickle stream could not be fully parsed" });
    return { format: "pickle", globals: parsed.globals, findings, decision: parsed.truncated && decision === "allow" ? "require_approval" : decision };
  }
  return { format: "unknown", decision: "allow", findings: [], globals: [] };
}
