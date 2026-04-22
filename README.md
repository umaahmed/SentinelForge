# SentinelForge
**Forensic Intelligence & Data Exposure Analysis Engine**

SentinelForge is a professional cybersecurity utility designed to scan, detect, and automatically remediate sensitive data leaks within local directories. It moves beyond static pattern matching by implementing Information Theory mathematics and behavioral anomaly profiling.

## Core Capabilities
* **Cryptographic Hashing:** Generates SHA256 fingerprints to ensure legal evidence integrity.
* **Algorithmic Detection:** Utilizes Shannon Entropy to detect unstructured cryptographic secrets (API Keys, Tokens).
* **Stateful Differential Engine:** Tracks temporal changes across multiple audit sessions to build a timeline of data tampering.
* **Automated Remediation:** Features a vault system that safely copies, sanitizes, and redacts compromised text files automatically.

## Installation
1. Clone the repository.
2. Install dependencies: `pip install -r requirements.txt`
3. Execute the engine: `python main.py`