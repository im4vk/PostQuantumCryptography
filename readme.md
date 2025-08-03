# Post-Quantum Cryptography Implementation

A comprehensive implementation of Post-Quantum Cryptography algorithms for educational and research purposes.

## 🔐 Overview

This project implements the latest NIST-standardized post-quantum cryptographic algorithms, providing a comprehensive understanding of quantum-resistant cryptography.

## 📚 Implemented Algorithms

### Lattice-Based Cryptography
- **Kyber (ML-KEM)** - Key Encapsulation Mechanism
- **Dilithium (ML-DSA)** - Digital Signature Algorithm
- **FALCON** - Compact Digital Signatures

### Hash-Based Cryptography
- **SPHINCS+** - Stateless Hash-Based Signatures

### Code-Based Cryptography
- **Classic McEliece** - Key Encapsulation

## 🚀 Quick Start

```bash
cd zzpostquantCrypt
pip install -r requirements.txt
python examples/demo_kyber.py
```

## 📁 Project Structure

```
zzpostquantCrypt/
├── src/
│   ├── lattice/
│   │   ├── kyber.py          # Kyber implementation
│   │   ├── dilithium.py      # Dilithium implementation
│   │   ├── falcon.py         # FALCON implementation
│   │   └── utils.py          # Lattice utilities
│   ├── hash_based/
│   │   └── sphincs_plus.py   # SPHINCS+ implementation
│   ├── code_based/
│   │   └── mceliece.py       # Classic McEliece
│   └── utils/
│       ├── math_utils.py     # Mathematical utilities
│       ├── ntt.py           # Number Theoretic Transform
│       └── sampling.py       # Cryptographic sampling
├── tests/
│   ├── test_kyber.py
│   ├── test_dilithium.py
│   └── test_vectors/         # NIST test vectors
├── examples/
│   ├── demo_kyber.py
│   ├── demo_dilithium.py
│   └── benchmarks.py
├── docs/
│   ├── lattice_theory.md
│   ├── security_analysis.md
│   └── implementation_notes.md
└── research/
    └── papers/               # Relevant research papers
```

## 🔬 Key Features

- **NIST-compliant implementations** of standardized algorithms
- **Educational focus** with detailed mathematical explanations
- **Comprehensive test suite** with official test vectors
- **Performance benchmarks** and security analysis
- **Modular design** for easy extension and research

## 🎯 Learning Objectives

1. **Understand quantum threats** to classical cryptography
2. **Master lattice-based cryptography** fundamentals
3. **Implement key encapsulation** and digital signatures
4. **Analyze security properties** and performance characteristics
5. **Explore cutting-edge research** in post-quantum cryptography

## ⚠️ Important Notes

- This is **educational/research code** - not production-ready
- Implementations prioritize **clarity and understanding**
- **Side-channel protections** are not included
- Use established libraries like **liboqs** for production systems

## 📖 Mathematical Background

### Lattice-Based Cryptography

Post-quantum security relies on the difficulty of lattice problems:

- **Learning With Errors (LWE)**: Finding secret vectors in noisy linear systems
- **Ring-LWE**: LWE over polynomial rings for efficiency
- **Module-LWE**: Generalization balancing security and performance

### Key Concepts

- **Lattices**: Discrete subgroups of vector spaces
- **Hard Problems**: SVP, CVP, LWE variants
- **Number Theoretic Transform**: Fast polynomial multiplication
- **Rejection Sampling**: Secure random sampling techniques

## 🔬 Research Integration

This implementation is based on cutting-edge research papers:

- [Kyber NIST Submission](https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf)
- [Dilithium NIST Submission](https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf)
- [FALCON Specification](https://falcon-sign.info/falcon.pdf)

## 🚀 Getting Started

See the [examples/](examples/) directory for hands-on demonstrations of each algorithm.

---

*Building quantum-resistant cryptography for the future* 🔒