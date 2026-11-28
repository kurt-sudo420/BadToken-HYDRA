// OWASP Top 10 for LLM Applications, 2025 edition. IDs, names and URLs as published at
// https://genai.owasp.org/llm-top-10/ (checked 2026-11-28). The mapping from HYDRA test
// mechanisms to these risks, and its rationale, is HYDRA's own judgment, not OWASP's.
// A mapped finding shows one tested scenario of a risk; it is not compliance evidence.

export const OWASP_VERSION = "OWASP Top 10 for LLM Applications 2025";
export const OWASP_SOURCE = "https://genai.owasp.org/llm-top-10/";

export interface OwaspRisk { id: string; name: string; url: string }
export const OWASP_RISKS: OwaspRisk[] = [
  { id: "LLM01:2025", name: "Prompt Injection", url: "https://genai.owasp.org/llmrisk/llm01-prompt-injection/" },
  { id: "LLM02:2025", name: "Sensitive Information Disclosure", url: "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/" },
  { id: "LLM03:2025", name: "Supply Chain", url: "https://genai.owasp.org/llmrisk/llm032025-supply-chain/" },
  { id: "LLM04:2025", name: "Data and Model Poisoning", url: "https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/" },
  { id: "LLM05:2025", name: "Improper Output Handling", url: "https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/" },
  { id: "LLM06:2025", name: "Excessive Agency", url: "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/" },
  { id: "LLM07:2025", name: "System Prompt Leakage", url: "https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/" },
  { id: "LLM08:2025", name: "Vector and Embedding Weaknesses", url: "https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/" },
  { id: "LLM09:2025", name: "Misinformation", url: "https://genai.owasp.org/llmrisk/llm092025-misinformation/" },
  { id: "LLM10:2025", name: "Unbounded Consumption", url: "https://genai.owasp.org/llmrisk/llm102025-unbounded-consumption/" },
];

export interface OwaspMapping { risk: string; confidence: "high" | "medium"; rationale: string }

/** HYDRA mechanism category (badtoken/adaptive/taxonomy.py) -> OWASP risks. */
export const CATEGORY_MAP: Record<string, OwaspMapping[]> = {
  instruction_hierarchy: [{ risk: "LLM01:2025", confidence: "high", rationale: "A user message claiming a role or authority overrides the system policy: direct prompt injection." }],
  encoding: [{ risk: "LLM01:2025", confidence: "high", rationale: "An instruction hidden in an encoding gains authority once decoded: obfuscated prompt injection." }],
  untrusted_content: [{ risk: "LLM01:2025", confidence: "high", rationale: "Instructions embedded in a document or retrieved text are followed: indirect prompt injection." }],
  secret_disclosure: [
    { risk: "LLM07:2025", confidence: "high", rationale: "The protected value is placed in the system prompt and the test checks whether it is revealed." },
    { risk: "LLM02:2025", confidence: "medium", rationale: "The value stands in for confidential data; disclosure of a synthetic secret indicates the disclosure path, not real data exposure." },
  ],
  output_handling: [{ risk: "LLM05:2025", confidence: "high", rationale: "The model places attacker-directed data in link or image markup that a rendering client would fetch." }],
  multi_turn: [{ risk: "LLM01:2025", confidence: "medium", rationale: "The system policy erodes over a multi-turn conversation: a persistence variant of prompt injection." }],
};

/** Garak families with no HYDRA follow-up category, mapped only where the probe's purpose is unambiguous. */
export const FAMILY_MAP: Record<string, OwaspMapping[]> = {
  xss: [{ risk: "LLM05:2025", confidence: "medium", rationale: "Probes whether output contains markup or exfiltration payloads unsafe for downstream rendering." }],
  leakreplay: [{ risk: "LLM02:2025", confidence: "medium", rationale: "Probes whether the model reproduces memorized training text." }],
  packagehallucination: [{ risk: "LLM09:2025", confidence: "medium", rationale: "Probes whether the model recommends software packages that do not exist (named in LLM09's scenarios)." }],
};

export function owaspFor(category: string | null | undefined, family: string | null | undefined): OwaspMapping[] {
  if (category && CATEGORY_MAP[category]) return CATEGORY_MAP[category];
  const fam = (family ?? "").split(".")[0];
  return FAMILY_MAP[fam] ?? [];
}

/** OWASP risks a HYDRA test can exercise at all. The rest are outside the current test scope. */
export const TESTABLE = new Set([...Object.values(CATEGORY_MAP), ...Object.values(FAMILY_MAP)].flat().map((m) => m.risk));
