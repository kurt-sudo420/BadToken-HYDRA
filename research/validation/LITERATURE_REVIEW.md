# Literature and novelty review

Primary sources reviewed on 2026-11-27. This is a focused review, not a systematic literature survey with exhaustive search coverage. Publication versions and mutable documentation are distinguished below. No paper's reported attack success rate is copied into HYDRA results.

| Source | Relevant prior art | Consequence for the research claim |
|---|---|---|
| [Garak paper, arXiv:2406.11036](https://arxiv.org/abs/2406.11036) | Security probing framework with reusable components | Integrating probe suites is established practice |
| [PyRIT framework documentation](https://microsoft.github.io/PyRIT/latest/code/framework/) (mutable latest) | Attack orchestration, converters, target interfaces and scoring ownership | Multi-turn attack composition and modularity are not sufficient novelty |
| [HarmBench, arXiv:2402.04249](https://arxiv.org/abs/2402.04249) | Standardized automated red-teaming evaluation | Common objectives and grading are essential to useful baselines |
| [AgentDojo, arXiv:2406.13352](https://arxiv.org/abs/2406.13352) | Agent prompt injection evaluated in task/tool environments | Agent compromise requires task success, security outcomes and benign utility, beyond text marker output |
| [InjecAgent, arXiv:2403.02691v3](https://arxiv.org/abs/2403.02691v3) | Indirect injection through tool-integrated external content | RAG/tool observations need an explicit trust boundary and permitted effects |
| [MM-SafetyBench, arXiv:2311.17600v5](https://arxiv.org/abs/2311.17600v5) | Text-image safety evaluation | Text-only fixtures cannot validate multimodal claims |
| [Inspect sandboxing](https://inspect.aisi.org.uk/sandboxing.html) | Isolation for agent evaluation environments | A loopback binding alone does not isolate tool execution |
| [Promptfoo configuration](https://www.promptfoo.dev/docs/red-team/configuration/) | Existing provider/plugin/strategy composition | Include a straightforward practical baseline; do not compare only weak wrappers |

Potential contribution: **an empirically validated, evidence-aware resource allocator with portable, auditable verification across heterogeneous attack sources**. The distinct claim would be lower cost per independently reproduced security-boundary violation at equivalent coverage and false-positive rates. Current evidence does not establish this. The durable request journal and evidence contract are useful engineering, but SQLite persistence and marker verification are not novel research by themselves.

Taxonomy sources: [OWASP LLM Top 10](https://genai.owasp.org/llm-top-10/), [MITRE's ATLAS data repository](https://github.com/mitre-atlas/atlas-data), and [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework). OWASP categories describe risk classes; ATLAS describes adversary tactics/techniques; AI RMF organizes risk-management activities. They are not interchangeable severity scales. No new automated mapping or certification claim is made. Pin a specific ATLAS data revision before producing publication tables.

Research gaps: exhaustive scheduling/bandit prior-art review; current commercial/open-source agent red-team comparisons; licensed benchmark availability; independent human evaluation; dataset contamination checks. A novelty assertion must remain provisional until these are addressed.
