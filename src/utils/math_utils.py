"""
Mathematical utilities for Post-Quantum Cryptography.

This module provides fundamental mathematical operations used across
various PQC algorithms, particularly for lattice-based cryptography.
"""

import secrets
from typing import List, Tuple
# import numpy as np  # Remove numpy dependency for educational implementation


class ModularArithmetic:
    """Efficient modular arithmetic operations."""
    
    def __init__(self, modulus: int):
        self.q = modulus
    
    def reduce(self, x: int) -> int:
        """Reduce x modulo q to symmetric range [-q/2, q/2)."""
        x = x % self.q
        if x >= self.q // 2:
            x -= self.q
        return x
    
    def add(self, a: int, b: int) -> int:
        """Modular addition."""
        return (a + b) % self.q
    
    def subtract(self, a: int, b: int) -> int:
        """Modular subtraction."""
        return (a - b) % self.q
    
    def multiply(self, a: int, b: int) -> int:
        """Modular multiplication."""
        return (a * b) % self.q


class PolynomialRing:
    """
    Polynomial ring operations for lattice-based cryptography.
    
    Implements operations in the ring R_q = Z_q[X]/(X^n + 1)
    where n is typically a power of 2.
    """
    
    def __init__(self, n: int, q: int):
        self.n = n  # Polynomial degree
        self.q = q  # Coefficient modulus
        self.mod_arith = ModularArithmetic(q)
    
    def reduce_poly(self, poly: List[int]) -> List[int]:
        """
        Reduce polynomial modulo (X^n + 1).
        
        This implements the cyclotomic polynomial reduction used in
        Ring-LWE based schemes like Kyber.
        """
        if len(poly) <= self.n:
            return [self.mod_arith.reduce(coeff) for coeff in poly]
        
        result = [0] * self.n
        for i, coeff in enumerate(poly):
            pos = i % self.n
            if i >= self.n and (i // self.n) % 2 == 1:
                # Coefficient of X^(n+k) becomes -coeff*X^k due to X^n = -1
                result[pos] = self.mod_arith.subtract(result[pos], coeff)
            else:
                result[pos] = self.mod_arith.add(result[pos], coeff)
        
        return [self.mod_arith.reduce(coeff) for coeff in result]
    
    def add_poly(self, a: List[int], b: List[int]) -> List[int]:
        """Add two polynomials coefficient-wise."""
        max_len = max(len(a), len(b))
        a_padded = a + [0] * (max_len - len(a))
        b_padded = b + [0] * (max_len - len(b))
        
        result = [self.mod_arith.add(a_padded[i], b_padded[i]) 
                 for i in range(max_len)]
        return self.reduce_poly(result)
    
    def multiply_poly(self, a: List[int], b: List[int]) -> List[int]:
        """
        Multiply two polynomials in the ring R_q.
        
        For efficiency, this should use NTT (Number Theoretic Transform)
        in production implementations.
        """
        if not a or not b:
            return [0] * self.n
        
        # School multiplication (inefficient but clear)
        result = [0] * (len(a) + len(b) - 1)
        for i, coeff_a in enumerate(a):
            for j, coeff_b in enumerate(b):
                result[i + j] = self.mod_arith.add(
                    result[i + j], 
                    self.mod_arith.multiply(coeff_a, coeff_b)
                )
        
        return self.reduce_poly(result)


class LatticeUtils:
    """Utility functions for lattice-based cryptography."""
    
    @staticmethod
    def centered_binomial_distribution(eta: int, length: int) -> List[int]:
        """
        Sample from centered binomial distribution with parameter eta.
        
        This is used for error sampling in Kyber and similar schemes.
        The distribution has variance eta/2 and produces small noise.
        """
        result = []
        for _ in range(length):
            # Sample 2*eta uniform bits
            bits = [secrets.randbits(1) for _ in range(2 * eta)]
            
            # Compute sum of first eta bits minus sum of last eta bits
            sum1 = sum(bits[:eta])
            sum2 = sum(bits[eta:])
            result.append(sum1 - sum2)
        
        return result
    
    @staticmethod
    def uniform_sampling(q: int, length: int) -> List[int]:
        """Sample uniformly from Z_q."""
        return [secrets.randbelow(q) for _ in range(length)]
    
    @staticmethod
    def compress(x: int, q: int, d: int) -> int:
        """
        Compress an element from Z_q to d bits.
        
        Used in Kyber for ciphertext compression.
        """
        return round((2**d * x) / q) % (2**d)
    
    @staticmethod
    def decompress(x: int, q: int, d: int) -> int:
        """
        Decompress a d-bit element back to Z_q.
        
        Inverse of the compress operation.
        """
        return round((q * x) / (2**d))


def bytes_to_bits(data: bytes) -> List[int]:
    """Convert bytes to list of bits (LSB first)."""
    bits = []
    for byte in data:
        for i in range(8):
            bits.append((byte >> i) & 1)
    return bits


def bits_to_bytes(bits: List[int]) -> bytes:
    """Convert list of bits to bytes (LSB first)."""
    if len(bits) % 8 != 0:
        bits = bits + [0] * (8 - len(bits) % 8)
    
    result = []
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits):
                byte |= bits[i + j] << j
        result.append(byte)
    
    return bytes(result)


def secure_random_bytes(length: int) -> bytes:
    """Generate cryptographically secure random bytes."""
    return secrets.token_bytes(length)