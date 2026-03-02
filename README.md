# PQC Migration Framework & Audit Suite

A comprehensive reference architecture for transitioning legacy cryptographic systems to **NIST-standard Post-Quantum Cryptography (PQC)**. This project demonstrates "Crypto-Agility" through a modular framework supporting Kyber768 (KEM) and Dilithium3 (Signatures).

## 🚀 Key Features
* **PQC Abstraction Layer (CAL):** A unified interface for swapping classical and quantum primitives.
* **Hybrid Handshake:** Implementation of X25519 + Kyber768 for "Harvest Now, Decrypt Later" protection.
* **Vulnerability Scanner:** Automated generation of a **Cryptographic Bill of Materials (CBOM)**.
* **Post-Quantum CA:** A full Trust Chain simulator using Dilithium3 signatures.
* **IoT Gateway:** A legacy-to-PQC bridge for constrained hardware.

## 🛠️ Quick Start (Docker)
The easiest way to view the project is using Docker. This will run the integration suite and host the command center.

1. **Build the Image:**
   ```bash
   docker build -t pqc-suite .
