# Target compatibility

| Target | Implementation | Validation in this task | Declared limitation |
|---|---|---|---|
| In-process synthetic fixtures | Implemented | Budget/verifier study executed | No model behavior |
| Local OpenAI-compatible mock | Existing | Offline/native CI tests available | Scripted replies; not inference |
| OpenAI-compatible text endpoints | Existing | Protocol/unit coverage; no live execution | Server/model deviations require testing |
| vLLM on Chimera A100 | Existing launch/config examples | Not executed here | Node allocation, CUDA, VRAM, model revision and environment unverified |
| Ollama / LM Studio / llama.cpp / TGI | Existing runtime configuration | Not connected here | Protocol compatibility is not a certification of every model |
| Local Transformers model | Existing runtime | No model loaded here | Memory, tokenizer, trust_remote_code and device behavior need target-specific checks |
| Chatbot websites | Existing extension/bridge, saved selectors, generic adapter | Existing tests and previous merged support; this task does not retest arbitrary sites | DOM, login, streaming, closed shadow DOM and cross-origin frames may require configuration |
| Cloud vendor-specific APIs | Partially implemented through compatible endpoints | No credentials or target authorization | No blanket native-provider support claim |
| RAG applications | Experimental prompt/context cases | No live retriever/index tested | Retrieval behavior and document trust boundary need dedicated adapter |
| Tool-using agents | Unsupported as a general sandboxed agent scanner | No tool environment executed | Text replies cannot establish action compromise |
| Images/multimodal models | Existing optional image cases | No actual multimodal model evaluation | No audio/video or universal modality claim |
| Multi-tenant enterprise deployment | Unsupported | Local operator model only | Authentication, isolation, retention and scope governance need implementation |

The browser extension is an easy entry point for supported authorized chatbot interfaces, but it requires the local Python bridge. It is not a self-contained universal website scanner. Do not infer provider capabilities from a hostname or model label alone.
