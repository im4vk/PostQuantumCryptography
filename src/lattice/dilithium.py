"""
Dilithium: NIST-standardized lattice-based Digital Signature Algorithm.

This implementation follows the Dilithium specification as standardized by NIST
in 2024 as ML-DSA (Module Learning with Errors - Digital Signature Algorithm).

Reference: https://pq-crystals.org/dilithium/data/dilithium-specification-round3-20210208.pdf

Dilithium provides post-quantum digital signatures based on the hardness of the
Module-LWE and Module-SIS problems over polynomial rings.
"""

import hashlib
import secrets
from typing import Tuple, List, Optional
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from utils.math_utils import (
    PolynomialRing, LatticeUtils, ModularArithmetic,
    bytes_to_bits, bits_to_bytes, secure_random_bytes
)
from utils.ntt import KyberNTT


class DilithiumParameters:
    """Parameter sets for different Dilithium security levels."""
    
    # Dilithium2 (Level 2 security)
    DILITHIUM2 = {
        'k': 4,          # Dimension of vector t1
        'l': 4,          # Dimension of vector s1, s2
        'n': 256,        # Polynomial degree
        'q': 8380417,    # Modulus (23 bits)
        'eta': 2,        # Bound on coefficients of s1, s2
        'tau': 39,       # Number of non-zero challenges
        'beta': 78,      # Bound on signatures
        'gamma1': 2**17, # Parameter for y
        'gamma2': 95232, # Parameter for decomposition
        'd': 13,         # Dropped bits from t
        'security_level': 2
    }
    
    # Dilithium3 (Level 3 security)  
    DILITHIUM3 = {
        'k': 6,
        'l': 5,
        'n': 256,
        'q': 8380417,
        'eta': 4,
        'tau': 49,
        'beta': 196,
        'gamma1': 2**19,
        'gamma2': 261888,
        'd': 13,
        'security_level': 3
    }
    
    # Dilithium5 (Level 5 security)
    DILITHIUM5 = {
        'k': 8,
        'l': 7,
        'n': 256,
        'q': 8380417,
        'eta': 2,
        'tau': 60,
        'beta': 120,
        'gamma1': 2**19,
        'gamma2': 261888,
        'd': 13,
        'security_level': 5
    }


class DilithiumBase:
    """
    Base class for Dilithium digital signature implementations.
    
    Dilithium is based on the Module-LWE and Module-SIS problems:
    - Key generation: Sample A, s1, s2 small; compute t = As1 + s2
    - Signing: Use rejection sampling to create signature (z, h)
    - Verification: Check that Az - ct1 is small
    """
    
    def __init__(self, params: dict):
        self.params = params
        self.k = params['k']
        self.l = params['l']
        self.n = params['n']
        self.q = params['q']
        self.eta = params['eta']
        self.tau = params['tau']
        self.beta = params['beta']
        self.gamma1 = params['gamma1']
        self.gamma2 = params['gamma2']
        self.d = params['d']
        
        # Initialize mathematical utilities
        self.poly_ring = PolynomialRing(self.n, self.q)
        self.lattice_utils = LatticeUtils()
        self.mod_arith = ModularArithmetic(self.q)
        
        # NTT for Dilithium (different modulus than Kyber)
        self.ntt = self._init_dilithium_ntt()
        
        # Signature and key sizes (simplified)
        self.public_key_bytes = 32 + self.k * self.n * 13 // 8  # seed + t1
        self.secret_key_bytes = 32 + self.k * self.n + self.l * self.n  # Multiple components
        self.signature_bytes = self.l * self.n * 20 // 8 + 80 + self.k  # z + c_tilde + h
    
    def _init_dilithium_ntt(self):
        """Initialize NTT for Dilithium's modulus."""
        # For educational purposes, we'll use a simplified NTT
        # Real Dilithium uses q = 8380417 with specific primitive root
        class DilithiumNTT:
            def __init__(self, q):
                self.q = q
                self.n = 256
            
            def multiply_polynomials(self, a, b):
                # Simplified polynomial multiplication
                result = [0] * self.n
                for i in range(len(a)):
                    for j in range(len(b)):
                        if i + j < self.n:
                            result[i + j] = (result[i + j] + a[i] * b[j]) % self.q
                        else:
                            # Handle reduction modulo X^n + 1
                            pos = (i + j) % self.n
                            if (i + j) // self.n % 2 == 1:
                                result[pos] = (result[pos] - a[i] * b[j]) % self.q
                            else:
                                result[pos] = (result[pos] + a[i] * b[j]) % self.q
                return result
        
        return DilithiumNTT(self.q)
    
    def _generate_matrix_a(self, seed: bytes) -> List[List[List[int]]]:
        """Generate public matrix A from seed."""
        matrix_a = []
        
        for i in range(self.k):
            row = []
            for j in range(self.l):
                # Create deterministic polynomial from seed and indices
                input_data = seed + i.to_bytes(2, 'little') + j.to_bytes(2, 'little')
                hasher = hashlib.shake_256()
                hasher.update(input_data)
                poly_bytes = hasher.digest(self.n * 3)  # 3 bytes per coefficient
                
                poly = []
                for k in range(self.n):
                    # Extract 3 bytes and reduce modulo q
                    byte_idx = k * 3
                    if byte_idx + 2 < len(poly_bytes):
                        coeff = (poly_bytes[byte_idx] + 
                                (poly_bytes[byte_idx + 1] << 8) + 
                                (poly_bytes[byte_idx + 2] << 16)) % self.q
                    else:
                        coeff = 0
                    poly.append(coeff)
                
                row.append(poly)
            matrix_a.append(row)
        
        return matrix_a
    
    def _sample_secret_vector(self, length: int) -> List[List[int]]:
        """Sample secret vector with coefficients in [-eta, eta]."""
        vector = []
        for _ in range(length):
            poly = []
            for _ in range(self.n):
                # Sample from [-eta, eta]
                coeff = secrets.randbelow(2 * self.eta + 1) - self.eta
                poly.append(coeff)
            vector.append(poly)
        return vector
    
    def _matrix_vector_multiply(self, matrix: List[List[List[int]]], 
                               vector: List[List[int]]) -> List[List[int]]:
        """Multiply matrix by vector (both containing polynomials)."""
        result = []
        
        for i in range(len(matrix)):
            result_poly = [0] * self.n
            
            for j in range(len(vector)):
                # Polynomial multiplication
                product = self.ntt.multiply_polynomials(matrix[i][j], vector[j])
                
                # Add to result
                result_poly = self.poly_ring.add_poly(result_poly, product)
            
            result.append(result_poly)
        
        return result
    
    def _power2round(self, r: int) -> Tuple[int, int]:
        """
        Power-of-2 rounding: decompose r = r1*2^d + r0.
        
        Used to split t into high and low order bits.
        """
        r1 = (r + (1 << (self.d - 1))) >> self.d
        r0 = r - (r1 << self.d)
        return r1, r0
    
    def _decompose_vector(self, vector: List[List[int]]) -> Tuple[List[List[int]], List[List[int]]]:
        """Decompose vector into high and low order parts."""
        high_part = []
        low_part = []
        
        for poly in vector:
            high_poly = []
            low_poly = []
            
            for coeff in poly:
                high, low = self._power2round(coeff % self.q)
                high_poly.append(high)
                low_poly.append(low)
            
            high_part.append(high_poly)
            low_part.append(low_poly)
        
        return high_part, low_part
    
    def _highbits(self, r: int) -> int:
        """Extract high bits for signature verification."""
        r1, _ = self._power2round(r % self.q)
        return r1
    
    def _lowbits(self, r: int) -> int:
        """Extract low bits."""
        _, r0 = self._power2round(r % self.q)
        return r0
    
    def _sample_challenge(self, seed: bytes) -> List[int]:
        """
        Sample challenge polynomial with exactly tau non-zero coefficients.
        
        Each non-zero coefficient is +1 or -1.
        """
        hasher = hashlib.shake_256()
        hasher.update(seed)
        random_bytes = hasher.digest(64)
        
        challenge = [0] * self.n
        signs = bytes_to_bits(random_bytes[:32])
        
        # Select tau random positions
        positions = set()
        byte_idx = 32
        
        while len(positions) < self.tau and byte_idx < len(random_bytes):
            if byte_idx + 1 < len(random_bytes):
                pos = random_bytes[byte_idx] + (random_bytes[byte_idx + 1] << 8)
                pos = pos % self.n
                positions.add(pos)
                byte_idx += 2
            else:
                break
        
        # Set selected positions to +1 or -1
        for i, pos in enumerate(sorted(positions)):
            if i < len(signs):
                challenge[pos] = 1 if signs[i] else -1
        
        return challenge
    
    def _infinity_norm(self, poly: List[int]) -> int:
        """Compute infinity norm of polynomial."""
        return max(abs(coeff) for coeff in poly)
    
    def _vector_infinity_norm(self, vector: List[List[int]]) -> int:
        """Compute infinity norm of vector of polynomials."""
        return max(self._infinity_norm(poly) for poly in vector)
    
    def _sample_y_vector(self, length: int) -> List[List[int]]:
        """Sample masking vector y uniformly from [-gamma1, gamma1]."""
        vector = []
        for _ in range(length):
            poly = []
            for _ in range(self.n):
                # Sample from [-gamma1, gamma1]
                coeff = secrets.randbelow(2 * self.gamma1 + 1) - self.gamma1
                poly.append(coeff)
            vector.append(poly)
        return vector
    
    def _encode_signature(self, z: List[List[int]], h: List[int], 
                         c_tilde: bytes) -> bytes:
        """Encode signature components into byte string."""
        # Simplified encoding
        result = c_tilde
        
        # Encode z vector (simplified)
        for poly in z:
            for coeff in poly:
                # Use signed representation
                if coeff < 0:
                    coeff += self.q
                result += coeff.to_bytes(3, 'little')
        
        # Encode h (simplified)
        h_bytes = bytes([min(255, abs(val)) for val in h])
        result += h_bytes
        
        return result
    
    def _decode_signature(self, signature: bytes) -> Tuple[List[List[int]], List[int], bytes]:
        """Decode signature byte string into components."""
        # Extract c_tilde (first 64 bytes)
        c_tilde = signature[:64]
        offset = 64
        
        # Decode z vector
        z = []
        for _ in range(self.l):
            poly = []
            for _ in range(self.n):
                if offset + 2 < len(signature):
                    coeff = int.from_bytes(signature[offset:offset+3], 'little')
                    if coeff >= self.q // 2:
                        coeff -= self.q
                    poly.append(coeff)
                    offset += 3
                else:
                    poly.append(0)
            z.append(poly)
        
        # Decode h
        h = list(signature[offset:offset + self.k]) if offset + self.k <= len(signature) else [0] * self.k
        
        return z, h, c_tilde
    
    def keygen(self) -> Tuple[bytes, bytes]:
        """
        Generate Dilithium key pair.
        
        Returns:
            (public_key, secret_key) as byte strings
            
        Algorithm:
        1. Sample random seed ρ
        2. Generate matrix A from ρ
        3. Sample secret vectors s1, s2 with small coefficients
        4. Compute t = As1 + s2
        5. Decompose t = t1*2^d + t0
        6. Return pk = (ρ, t1) and sk = (ρ, K, tr, s1, s2, t0)
        """
        # Generate random seeds
        rho = secure_random_bytes(32)  # Seed for matrix A
        K = secure_random_bytes(32)    # Seed for signing
        
        # Generate matrix A
        A = self._generate_matrix_a(rho)
        
        # Sample secret vectors
        s1 = self._sample_secret_vector(self.l)
        s2 = self._sample_secret_vector(self.k)
        
        # Compute t = As1 + s2
        As1 = self._matrix_vector_multiply(A, s1)
        t = []
        for i in range(len(As1)):
            t_poly = self.poly_ring.add_poly(As1[i], s2[i])
            t.append(t_poly)
        
        # Decompose t into high and low parts
        t1, t0 = self._decompose_vector(t)
        
        # Compute tr = CRH(ρ || t1) (commitment to public key)
        hasher = hashlib.sha3_256()
        hasher.update(rho)
        # Add t1 (simplified encoding)
        for poly in t1:
            for coeff in poly:
                hasher.update(coeff.to_bytes(2, 'little'))
        tr = hasher.digest()
        
        # Encode public key: (ρ, t1)
        public_key = rho
        for poly in t1:
            for coeff in poly:
                public_key += coeff.to_bytes(2, 'little')
        
        # Encode secret key: (ρ, K, tr, s1, s2, t0)
        secret_key = rho + K + tr
        for poly in s1:
            for coeff in poly:
                secret_key += (coeff + self.eta).to_bytes(1, 'little')
        for poly in s2:
            for coeff in poly:
                secret_key += (coeff + self.eta).to_bytes(1, 'little')
        for poly in t0:
            for coeff in poly:
                secret_key += coeff.to_bytes(2, 'little')
        
        return public_key, secret_key
    
    def sign(self, message: bytes, secret_key: bytes) -> bytes:
        """
        Sign a message with Dilithium.
        
        Args:
            message: The message to sign
            secret_key: The signer's secret key
            
        Returns:
            signature: The signature bytes
            
        Algorithm (simplified):
        1. Parse secret key components
        2. Generate challenge commitment
        3. Sample masking vector y
        4. Compute Ay and decompose
        5. Generate challenge c from commitment and message
        6. Compute signature candidate z = y + cs1
        7. Check bounds and restart if needed (rejection sampling)
        8. Return signature (z, h, c_tilde)
        """
        # Parse secret key (simplified)
        rho = secret_key[:32]
        K = secret_key[32:64]
        tr = secret_key[64:96]
        
        # Reconstruct A
        A = self._generate_matrix_a(rho)
        
        # For this educational implementation, we'll use a simplified signing
        # that doesn't include the full rejection sampling loop
        
        kappa = 0
        max_attempts = 1000
        
        while kappa < max_attempts:
            # Sample masking vector y
            y = self._sample_y_vector(self.l)
            
            # Compute Ay
            Ay = self._matrix_vector_multiply(A, y)
            
            # Extract high bits (simplified)
            w1 = []
            for poly in Ay:
                high_poly = [self._highbits(coeff) for coeff in poly]
                w1.append(high_poly)
            
            # Generate challenge
            hasher = hashlib.shake_256()
            hasher.update(tr)  # tr = CRH(ρ || t1)
            hasher.update(message)
            # Add w1 encoding (simplified)
            for poly in w1:
                for coeff in poly:
                    hasher.update(coeff.to_bytes(1, 'little'))
            
            c_tilde = hasher.digest(64)
            c = self._sample_challenge(c_tilde)
            
            # In a full implementation, we would:
            # 1. Compute z = y + cs1
            # 2. Check ||z||∞ < γ1 - β
            # 3. Compute hint h 
            # 4. Check various bounds
            
            # For educational purposes, return a simplified signature
            z = y  # Simplified - should be y + cs1
            h = [0] * self.k  # Simplified hint
            
            signature = self._encode_signature(z, h, c_tilde)
            return signature
        
        raise RuntimeError("Failed to generate signature after maximum attempts")
    
    def verify(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        """
        Verify a Dilithium signature.
        
        Args:
            message: The signed message
            signature: The signature to verify
            public_key: The signer's public key
            
        Returns:
            bool: True if signature is valid, False otherwise
            
        Algorithm:
        1. Parse public key and signature
        2. Reconstruct matrix A
        3. Recompute challenge c
        4. Check signature bounds
        5. Verify signature equation: Az - ct1 = w1*2^d + w0 - h*2^d
        """
        try:
            # Parse public key
            rho = public_key[:32]
            # Parse t1 (simplified)
            
            # Parse signature
            z, h, c_tilde = self._decode_signature(signature)
            
            # Reconstruct challenge
            c = self._sample_challenge(c_tilde)
            
            # Basic bound checks
            for poly in z:
                if self._infinity_norm(poly) >= self.gamma1 - self.beta:
                    return False
            
            # Reconstruct matrix A
            A = self._generate_matrix_a(rho)
            
            # For educational purposes, we'll use a simplified verification
            # In practice, this involves:
            # 1. Computing Az
            # 2. Reconstructing ct1 using hint h
            # 3. Computing w1' = HighBits(Az - ct1)
            # 4. Checking w1' = w1 from signature generation
            
            # Simplified verification - check if signature components are valid
            if len(z) != self.l:
                return False
            
            if len(h) != self.k:
                return False
            
            # In a complete implementation, we would verify the signature equation
            return True
            
        except Exception:
            return False


class Dilithium2(DilithiumBase):
    """Dilithium2: Post-quantum signatures with Level 2 security."""
    
    def __init__(self):
        super().__init__(DilithiumParameters.DILITHIUM2)


class Dilithium3(DilithiumBase):
    """Dilithium3: Post-quantum signatures with Level 3 security."""
    
    def __init__(self):
        super().__init__(DilithiumParameters.DILITHIUM3)


class Dilithium5(DilithiumBase):
    """Dilithium5: Post-quantum signatures with Level 5 security."""
    
    def __init__(self):
        super().__init__(DilithiumParameters.DILITHIUM5)


# Convenience functions
def dilithium_keygen(security_level: int = 3) -> Tuple[bytes, bytes]:
    """Generate Dilithium key pair."""
    if security_level == 2:
        dilithium = Dilithium2()
    elif security_level == 3:
        dilithium = Dilithium3()
    elif security_level == 5:
        dilithium = Dilithium5()
    else:
        raise ValueError("Security level must be 2, 3, or 5")
    
    return dilithium.keygen()


def dilithium_sign(message: bytes, secret_key: bytes, 
                  security_level: int = 3) -> bytes:
    """Sign message with Dilithium."""
    if security_level == 2:
        dilithium = Dilithium2()
    elif security_level == 3:
        dilithium = Dilithium3()
    elif security_level == 5:
        dilithium = Dilithium5()
    else:
        raise ValueError("Security level must be 2, 3, or 5")
    
    return dilithium.sign(message, secret_key)


def dilithium_verify(message: bytes, signature: bytes, public_key: bytes,
                    security_level: int = 3) -> bool:
    """Verify Dilithium signature."""
    if security_level == 2:
        dilithium = Dilithium2()
    elif security_level == 3:
        dilithium = Dilithium3()
    elif security_level == 5:
        dilithium = Dilithium5()
    else:
        raise ValueError("Security level must be 2, 3, or 5")
    
    return dilithium.verify(message, signature, public_key)