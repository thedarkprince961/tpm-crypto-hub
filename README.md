# tpm-crypto-hub

A framework for interfacing low-level hardware security modules and GPU operations with cryptographic data pathways.

`tpm-crypto-hub` provides a comprehensive set of modules designed to bridge the gap between high-level software demands and low-level hardware security capabilities, particularly focusing on Trusted Platform Modules (TPM) and advanced GPU acceleration for cryptographic operations.

## Features

*   **Hardware Security Module Interface:** Provides drivers and interfaces to communicate directly with hardware security modules, offering access to TPM functionalities (e.g., RSA, DSA, AEAD).
*   **GPU Cryptographic Operations:** Integrates GPU operations for accelerating demanding cryptographic tasks, such as signature generation and complex hashing processes.
*   **Cryptographic Pipelines:** Features dedicated modules for performing common and advanced cryptographic routines, ensuring secure and efficient data processing.
*   **Low-Level Hardware Configuration:** Facilitates configuration and interaction with system-level hardware components (e.g., GPIO).
*   **Modular Design:** Organized framework allowing disparate hardware and crypto functionalities to interact seamlessly through defined core utilities.

## System Architecture

This framework operates by abstracting interaction methods for hardware security domains, enabling control applications to securely offload complex cryptographic calculations to specialized hardware (TPM and GPU) while maintaining control over the data flow and management context. The architecture is rooted in low-level system interface definitions, utilizing modules for core data handling, hardware control, and specific cryptographic algorithms.

## Setup and Compilation

This project is built upon C and utilizes specific configuration files for managing runtime environment and hardware interaction.

### Prerequisites

*   A C compiler (e.g., GCC).
*   Required operating system headers for interfacing with system libraries and hardware drivers.

### Build Instructions

The framework requires careful configuration to enable specific hardware components. Configuration is handled via YAML files:

1.  **Configuration Files:** Configure the operational context and hardware bindings using `agent_config.yaml`, `messages.yaml`, and `k8s_resources.yaml`. These files define how the agent components interface with system resources and hardware targets.
2.  **Build Process:** Compile the source code (including `src/main.c` and related modules) incorporating the provided YAML configurations as runtime parameters.

The primary compilation will link the core components, including TPM operations (`psa_cipher`, `mldsa_sign`) and GPU routines (`kgmmu_gpu_operations`), into the final system interface.