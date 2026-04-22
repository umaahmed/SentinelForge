# SentinelForge
**Forensic Intelligence & Data Exposure Analysis Engine**

![SentinelForge Operational Dashboard](assets/dashboard.png)

SentinelForge is a professional cybersecurity utility designed to scan, detect, and automatically remediate sensitive data leaks within local directories. It moves beyond static pattern matching by implementing Information Theory mathematics and behavioral anomaly profiling.

## Core Capabilities
* **Cryptographic Hashing:** Generates SHA256 fingerprints to ensure legal evidence integrity.
* **Algorithmic Detection:** Utilizes Shannon Entropy to detect unstructured cryptographic secrets (API Keys, Tokens) that bypass standard regex engines.
* **Stateful Differential Engine:** Tracks temporal changes across multiple audit sessions to build a chronological timeline of data tampering.
* **Automated Remediation:** Features an active vault system that safely copies, sanitizes, and redacts compromised text files automatically.
* **Quantitative Risk Scoring:** Evaluates threat severity on a 0 to 100 scale using contextual proximity and base data type weighting.

## Installation
1. Clone the repository to your local machine.
2. Install the required dependencies using the terminal:
   `pip install -r requirements.txt`
3. Execute the core engine:
   `python main.py`

## Operational Workflow
1. Launch the SentinelForge interface.
2. Select a target directory for forensic analysis.
3. Review the Live Forensic Log and Target Intelligence panels for detected anomalies.
4. Execute the "Redact & Sanitize" protocol to isolate and clean infected text assets.