# Final scientific verdict: INCONCLUSIVE

Update 2026-11-28: [the common-engine follow-up](COMMON_ENGINE_RESULTS.md) demonstrates a scoped sharing benefit (36 versus 24 unique findings at 180 requests in one duplicate-fixture condition). Greedy scheduling beats round robin but loses to fixed order overall. This supports common evidence/accounting infrastructure, not adaptive-superiority or real-model claims. Full A–G remains unexecuted; the overall verdict is unchanged.

There is insufficient evidence to determine whether HYDRA's current or proposed orchestration outperforms strong standalone or simple combined baselines. No architectural replacement is recommended.

Supporting engineering evidence: the preserved baseline fails an attacker-only request cap in a deterministic local reproduction; the proposed implementation enforces it. Durable reservations, resume checks and stricter evidence semantics have targeted regression coverage. These justify correctness work independently of attack effectiveness.

Contradictory evidence for a superiority claim: the legacy benchmark gives Garak no verified findings by construction, measures its requests through output proxies, and can treat deterministic repeated seeds as independent. The new common verifier has only synthetic fixture validation. A–G and most ablations are not executed, and no real model is authorized for this task.

Confidence is high that the documented budget defect and comparison-design problems are real. Confidence about comparative efficacy, novelty and generalization is low. There is no statistically supported or practically established gain in verified vulnerabilities per target request. Fixture FPR=0 on one negative is not a population estimate.

Keep the functioning scanner and browser extension; improve transport/evidence integrity; finish common native adapters; benchmark the simple scheduler before adding selection complexity. The next scientifically meaningful result requires matched A–G runs, independent policy/target families, common verification, measured costs and blinded evaluation. If the simple baseline matches HYDRA, simplify. If the practical superiority threshold is met under independent replication, reconsider architectural promotion.
