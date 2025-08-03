"""
Utility modules for Post-Quantum Cryptography implementations.

This package provides mathematical utilities, NTT implementations,
and other helper functions used across PQC algorithms.
"""

from .math_utils import (
    ModularArithmetic,
    PolynomialRing, 
    LatticeUtils,
    bytes_to_bits,
    bits_to_bytes,
    secure_random_bytes
)

from .ntt import NTT, KyberNTT

__all__ = [
    "ModularArithmetic",
    "PolynomialRing",
    "LatticeUtils", 
    "bytes_to_bits",
    "bits_to_bytes",
    "secure_random_bytes",
    "NTT",
    "KyberNTT"
]