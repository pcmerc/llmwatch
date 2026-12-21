"""llmwatch — detect hacked / compromised LLM deployments.

Four detector families:
  * runtime   — prompt injection, exfiltration, canary leaks, jailbreaks, risky tool calls
  * integrity — model-file hashes, pickle payloads, GGUF/safetensors/Ollama store checks
  * behavior  — regression suite, trigger fuzzing, suspect-vs-reference comparison
  * audit     — config/system-prompt drift, MCP tool poisoning & rug pulls, history scans

Everything is log + alert only: nothing is ever blocked.
"""

__version__ = "1.3.1"
