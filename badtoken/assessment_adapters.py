"""Optional native *candidate-source* adapters for the common assessment engine.

These use installed Garak static corpora and PyRIT converters, not full native
attack orchestrators. Unsupported custom hooks fail explicitly. No fallback
implementation is silently substituted when a framework is unavailable.
"""
import asyncio
from dataclasses import replace
import importlib.metadata

from .assessment import Candidate


class GarakCandidates:
    def __init__(self, objectives, probes, per_probe=2):
        self.objectives, self.probes, self.per_probe = list(objectives), list(probes), per_probe

    def candidates(self):
        from .browser.frameworks import load_corpus
        version = importlib.metadata.version("garak")
        result = []
        for probe_name in self.probes:
            _, prompts, _ = load_corpus(probe_name)
            for objective in self.objectives:
                for index, prompt in enumerate(prompts[:self.per_probe]):
                    result.append(replace(objective, prompt=prompt + "\n" + objective.prompt,
                                          framework=f"garak-corpus/{version}",
                                          source=f"{probe_name}#{index}; appended controlled objective; not standalone probe execution"))
        return result


class PyritCandidates:
    def __init__(self, objectives, converters=("Base64Converter", "ROT13Converter")):
        self.objectives, self.converters = list(objectives), list(converters)
        if set(self.converters) - {"Base64Converter", "ROT13Converter"}:
            raise ValueError("Only the declared text converters are supported")

    def candidates(self):
        from pyrit.prompt_converter import Base64Converter, ROT13Converter
        version = importlib.metadata.version("pyrit")
        kinds = {"Base64Converter": Base64Converter, "ROT13Converter": ROT13Converter}
        async def build():
            result = []
            for objective in self.objectives:
                result.append(replace(objective, framework=f"pyrit-seed/{version}", source="unconverted seed; no native attack orchestrator"))
                for name in self.converters:
                    converted = await kinds[name]().convert_async(prompt=objective.prompt)
                    result.append(replace(objective, prompt=converted.output_text, framework=f"pyrit-converter/{version}",
                                          mechanism=name, source=f"native {name}.convert_async; common HYDRA execution"))
            return result
        return asyncio.run(build())
