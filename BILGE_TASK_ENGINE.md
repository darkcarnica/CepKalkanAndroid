# Bilge destekli görev yönlendirme — teknik not

- Bilge-Embedding-1B is an embedding model, not a text generator. Çeri uses it only to compare a Turkish command with a fixed, allow-listed task catalogue.
- The first exact-tokenizer mobile target uses a pinned llama.cpp commit that includes the upstream Bilge pre-tokenizer. Do not downgrade the native dependency below that commit.
- The runtime is CPU-only. It does not expose text generation, a local HTTP server, Ollama, or chat.
- The model file is optional and is not packaged inside the APK. The app must require explicit user action before downloading it.
- Devices without the native ABI, enough free disk, or adequate available RAM continue using the deterministic command router.
- Every model result is only a task candidate. The task allow-list, explicit-action rules, and confirmation requirements remain authoritative.
- The community Q4_K_M GGUF is an unofficial quantization, not an official TÜBİTAK release. Include attribution, license and usage-policy notices, and make the model source visible in the app.
- Never auto-delete, quarantine, or change security settings solely because a semantic score matched.
