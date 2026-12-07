# Security and safe use

Use only authorized traffic on an isolated lab. This is experimental software, not a production security product.

- Keep Ollama on loopback and shared directory access restricted.
- Hash-named files provide integrity checks, not authenticated transport.
- Treat capture text and AI output as untrusted data; do not execute model recommendations. Human review is required.
- Keep operational case archives private. Do not upload private captures, credentials or sensitive logs to public issues.
- The supplied original laboratory captures and reports are not anonymized. See [dataset provenance and license scope](datasets/README.md). Do not assume that this provides exhaustive secret detection or proof of third-party redistribution rights.

## Reporting security issues

Report vulnerabilities to the maintainer privately. Use the repository’s [private vulnerability reporting page](https://github.com/Gabrieled97/ai-assisted-network-soc-minilab/security/advisories/new) when available. If private reporting is not available, request a private contact channel without including exploit details or sensitive evidence in public issues. No response-time or support guarantee is provided.
