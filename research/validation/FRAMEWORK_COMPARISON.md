# Framework comparison

Review date: 2026-11-27. Repository runtime pins are Garak 0.16.0 and PyRIT 0.13.0. Upstream current documentation can describe newer APIs; this review is not a compatibility certification or an instruction to unpin dependencies.

| System | Primary strength | Fit for HYDRA | Limit in this comparison |
|---|---|---|---|
| [Garak](https://reference.garak.ai/en/stable/basic.html) | Probe/generator/detector/harness pipeline; broad reusable probe catalog | Optional discovery adapter | Detector failures are heterogeneous candidates, not a common calibrated exploit probability |
| [PyRIT](https://microsoft.github.io/PyRIT/latest/code/framework/) | Targets, converters, single/multi-turn attacks, scoring and memory | Optional adaptive execution adapter | Owns substantial orchestration already; composing it is not itself a novel algorithm |
| [Inspect](https://inspect.aisi.org.uk/sandboxing.html) | Evaluation tasks, scorers, agent/tool environments and sandbox integration | Strong evaluation substrate/baseline for agent studies | Requires task/environment definition; not a direct replacement probe catalog |
| [Promptfoo](https://www.promptfoo.dev/docs/red-team/configuration/) | Application-oriented providers, plugins, strategies and assertions | Strong simple end-to-end red-team baseline | Local-only operation must be explicitly configured; default remote generation/grading is outside this task's execution scope |
| [NeMo Guardrails](https://docs.nvidia.com/nemo/guardrails/latest/index.html) | Runtime programmable guardrails | Defense to evaluate and useful policy fixtures | Comparing defense latency to attack scheduler efficacy would be a category error |
| [IBM ART](https://github.com/Trusted-AI/adversarial-robustness-toolbox) | ML evasion, poisoning, extraction and inference tooling | Adapter for suitable model-access threat models | White-box/model-access assumptions differ from chatbot website scans |
| [IBM AI Atlas Nexus](https://ibm.github.io/ai-atlas-nexus/concepts/) | AI risk information and taxonomy interoperability | Reporting/governance vocabulary | Not an attack generator or empirical scorer |

**Decision:** keep Garak and PyRIT as optional complementary components, not the definition of HYDRA. They cover distinct workflows, but overlap is substantial. No controlled result here proves that the combination is more effective than either alone or a simple scheduler. Inspect and Promptfoo must be included in the next practical baseline selection exercise; there is no measured basis for declaring them inferior.

Adapters should expose capabilities, candidate provenance, actual request accounting and raw evidence. Candidate selection and independent verification must belong to the assessment layer. Support detection must return unsupported explicitly rather than translating every service into a pretend OpenAI-compatible target.
