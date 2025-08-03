"""
Kyber: NIST-standardized lattice-based Key Encapsulation Mechanism (KEM).

This implementation follows the Kyber specification as standardized by NIST
in 2024 as ML-KEM (Module Learning with Errors - Key Encapsulation Mechanism).

Reference: https://pq-crystals.org/kyber/data/kyber-specification-round3-20210804.pdf

Kyber provides post-quantum security based on the hardness of the Module-LWE
problem over polynomial rings.
"""

import hashlib
import secrets
from typing import Tuple, List
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from utils.math_utils import (
    PolynomialRing, LatticeUtils, ModularArithmetic,
    bytes_to_bits, bits_to_bytes, secure_random_bytes
)
from utils.ntt import KyberNTT


class KyberParameters:
    """Parameter sets for different Kyber security levels."""
    
    # Kyber-512 (Level 1 security)
    KYBER_512 = {
        'k': 2,          # Module dimension
        'n': 256,        # Polynomial degree  
        'q': 3329,       # Modulus
        'eta1': 3,       # Noise parameter for secrets
        'eta2': 2,       # Noise parameter for errors
        'du': 10,        # Ciphertext compression parameter
        'dv': 4,         # Ciphertext compression parameter
        'security_level': 1
    }
    
    # Kyber-768 (Level 3 security)
    KYBER_768 = {
        'k': 3,
        'n': 256,
        'q': 3329,
        'eta1': 2,
        'eta2': 2,
        'du': 10,
        'dv': 4,
        'security_level': 3
    }
    
    # Kyber-1024 (Level 5 security)
    KYBER_1024 = {
        'k': 4,
        'n': 256,
        'q': 3329,
        'eta1': 2,
        'eta2': 2,
        'du': 11,
        'dv': 5,
        'security_level': 5
    }


class KyberBase:
    """
    Base class for Kyber implementations.
    
    Kyber is based on the Module-LWE problem: given a matrix A ∈ Rq^(k×k)
    and vector b = As + e (mod q), where s,e are small, find s.
    """
    
    def __init__(self, params: dict):
        self.params = params
        self.k = params['k']
        self.n = params['n']
        self.q = params['q']
        self.eta1 = params['eta1']
        self.eta2 = params['eta2']
        self.du = params['du']
        self.dv = params['dv']
        
        # Initialize mathematical utilities
        self.poly_ring = PolynomialRing(self.n, self.q)
        self.lattice_utils = LatticeUtils()
        self.mod_arith = ModularArithmetic(self.q)
        self.ntt = KyberNTT()
        
        # Derived parameters
        self.shared_secret_bytes = 32  # 256-bit shared secret
        self.public_key_bytes = 32 * self.k * self.n // 8 + 32  # Simplified
        self.secret_key_bytes = 32 * self.k * self.n // 8
        self.ciphertext_bytes = 32 * (self.k * self.du + self.dv) // 8
    
    def _parse_public_key(self, pk_bytes: bytes) -> Tuple[List[List[int]], bytes]:
        """Parse public key into matrix A and vector t."""
        # In a full implementation, this would properly decode the public key
        # For educational purposes, we'll use a simplified approach
        seed_size = 32
        matrix_seed = pk_bytes[:seed_size]
        t_bytes = pk_bytes[seed_size:]
        
        # Generate matrix A from seed (simplified)
        A = self._generate_matrix_a(matrix_seed)
        
        # Parse vector t (simplified)
        t = self._bytes_to_poly_vector(t_bytes, self.k)
        
        return A, matrix_seed
    
    def _generate_matrix_a(self, seed: bytes) -> List[List[List[int]]]:
        """
        Generate the public matrix A from a seed.
        
        In Kyber, A is generated deterministically from a public seed
        using a cryptographic hash function (SHAKE-128).
        """
        matrix_a = []
        
        for i in range(self.k):
            row = []
            for j in range(self.k):
                # Create unique input for each matrix element
                input_data = seed + i.to_bytes(1, 'little') + j.to_bytes(1, 'little')
                
                # Use SHA3-256 as a simplified replacement for SHAKE-128
                hasher = hashlib.sha3_256()
                hasher.update(input_data)
                poly_bytes = hasher.digest()
                
                # Convert hash output to polynomial (simplified)
                poly = self._bytes_to_polynomial(poly_bytes)
                row.append(poly)
            
            matrix_a.append(row)
        
        return matrix_a
    
    def _bytes_to_polynomial(self, data: bytes) -> List[int]:
        """Convert bytes to polynomial coefficients in Zq."""
        poly = []
        for i in range(0, min(len(data), self.n * 2), 2):
            if i + 1 < len(data):
                # Combine two bytes and reduce modulo q
                coeff = (data[i] + (data[i + 1] << 8)) % self.q
                poly.append(coeff)
            else:
                poly.append(data[i] % self.q)
        
        # Pad to polynomial degree
        while len(poly) < self.n:
            poly.append(0)
        
        return poly[:self.n]
    
    def _polynomial_to_bytes(self, poly: List[int]) -> bytes:
        """Convert polynomial coefficients to bytes."""
        result = []
        for coeff in poly:
            coeff = coeff % self.q
            result.append(coeff & 0xFF)
            result.append((coeff >> 8) & 0xFF)
        return bytes(result)
    
    def _bytes_to_poly_vector(self, data: bytes, length: int) -> List[List[int]]:
        """Convert bytes to vector of polynomials."""
        bytes_per_poly = self.n * 2  # 2 bytes per coefficient
        vector = []
        
        for i in range(length):
            start = i * bytes_per_poly
            end = start + bytes_per_poly
            if end <= len(data):
                poly = self._bytes_to_polynomial(data[start:end])
            else:
                poly = [0] * self.n
            vector.append(poly)
        
        return vector
    
    def _poly_vector_to_bytes(self, vector: List[List[int]]) -> bytes:
        """Convert vector of polynomials to bytes."""
        result = b''
        for poly in vector:
            result += self._polynomial_to_bytes(poly)
        return result
    
    def _compress_polynomial(self, poly: List[int], d: int) -> List[int]:
        """Compress polynomial coefficients to d bits."""
        return [self.lattice_utils.compress(coeff, self.q, d) for coeff in poly]
    
    def _decompress_polynomial(self, compressed_poly: List[int], d: int) -> List[int]:
        """Decompress polynomial coefficients from d bits."""
        return [self.lattice_utils.decompress(coeff, self.q, d) 
                for coeff in compressed_poly]
    
    def _matrix_vector_multiply(self, matrix: List[List[List[int]]], 
                               vector: List[List[int]]) -> List[List[int]]:
        """
        Multiply matrix of polynomials by vector of polynomials.
        
        This is the core operation in Kyber: computing As for matrix A
        and vector s, where multiplication is in the polynomial ring.
        """
        result = []
        
        for i in range(len(matrix)):
            result_poly = [0] * self.n
            
            for j in range(len(vector)):
                # Polynomial multiplication using NTT for efficiency
                product = self.ntt.multiply_polynomials(matrix[i][j], vector[j])
                
                # Add to result polynomial
                result_poly = self.poly_ring.add_poly(result_poly, product)
            
            result.append(result_poly)
        
        return result
    
    def _add_noise_vector(self, vector: List[List[int]], 
                         noise: List[List[int]]) -> List[List[int]]:
        """Add noise vector to polynomial vector."""
        result = []
        for i in range(len(vector)):
            noisy_poly = self.poly_ring.add_poly(vector[i], noise[i])
            result.append(noisy_poly)
        return result
    
    def _sample_error_vector(self, length: int, eta: int) -> List[List[int]]:
        """Sample error vector from centered binomial distribution."""
        vector = []
        for _ in range(length):
            error_poly = self.lattice_utils.centered_binomial_distribution(eta, self.n)
            vector.append(error_poly)
        return vector
    
    def keygen(self) -> Tuple[bytes, bytes]:
        """
        Generate a Kyber key pair.
        
        Returns:
            (public_key, secret_key) as byte strings
            
        Algorithm:
        1. Generate random seed ρ
        2. Generate matrix A from seed ρ  
        3. Sample secret vector s from centered binomial distribution
        4. Sample error vector e from centered binomial distribution
        5. Compute t = As + e (mod q)
        6. Return pk = (A, t) and sk = s
        """
        # Generate random seed for matrix A
        rho = secure_random_bytes(32)
        
        # Generate matrix A from seed
        A = self._generate_matrix_a(rho)
        
        # Sample secret vector s from centered binomial distribution
        s = self._sample_error_vector(self.k, self.eta1)
        
        # Sample error vector e from centered binomial distribution  
        e = self._sample_error_vector(self.k, self.eta1)
        
        # Compute t = As + e (mod q)
        As = self._matrix_vector_multiply(A, s)
        t = self._add_noise_vector(As, e)
        
        # Encode public key: (seed for A, t)
        t_bytes = self._poly_vector_to_bytes(t)
        public_key = rho + t_bytes
        
        # Encode secret key: s
        secret_key = self._poly_vector_to_bytes(s)
        
        return public_key, secret_key
    
    def encaps(self, public_key: bytes) -> Tuple[bytes, bytes]:
        """
        Encapsulate a random shared secret.
        
        Args:
            public_key: The recipient's public key
            
        Returns:
            (ciphertext, shared_secret) as byte strings
            
        Algorithm:
        1. Sample random message m
        2. Parse public key to get A and t
        3. Sample randomness for encryption
        4. Compute ciphertext c = (u, v) where:
           - u = A^T r + e1 (mod q)
           - v = t^T r + e2 + decompress(m) (mod q)
        5. Derive shared secret from m
        """
        # Sample random message (will be hashed to derive shared secret)
        message = secure_random_bytes(32)
        
        # Parse public key
        A, rho = self._parse_public_key(public_key)
        
        # Parse t from public key (simplified)
        t_start = 32  # After the seed
        t_bytes = public_key[t_start:]
        t = self._bytes_to_poly_vector(t_bytes, self.k)
        
        # Sample random vector r from centered binomial distribution
        r = self._sample_error_vector(self.k, self.eta1)
        
        # Sample error vectors
        e1 = self._sample_error_vector(self.k, self.eta2)
        e2_poly = self.lattice_utils.centered_binomial_distribution(self.eta2, self.n)
        
        # Transpose matrix A and multiply by r
        A_transpose = [[A[j][i] for j in range(self.k)] for i in range(self.k)]
        Atr = self._matrix_vector_multiply(A_transpose, r)
        
        # Compute u = A^T r + e1 (mod q)
        u = self._add_noise_vector(Atr, e1)
        
        # Compute t^T r (inner product)
        ttr = [0] * self.n
        for i in range(self.k):
            product = self.ntt.multiply_polynomials(t[i], r[i])
            ttr = self.poly_ring.add_poly(ttr, product)
        
        # Convert message to polynomial in {0,1}^n (simplified)
        message_bits = bytes_to_bits(message)[:self.n]
        message_poly = [bit * (self.q // 2) for bit in message_bits]
        
        # Compute v = t^T r + e2 + message_poly (mod q)
        v = self.poly_ring.add_poly(ttr, e2_poly)
        v = self.poly_ring.add_poly(v, message_poly)
        
        # Compress and encode ciphertext
        u_compressed = [self._compress_polynomial(poly, self.du) for poly in u]
        v_compressed = self._compress_polynomial(v, self.dv)
        
        # Simplified ciphertext encoding
        ciphertext = self._encode_ciphertext(u_compressed, v_compressed)
        
        # Derive shared secret from message
        shared_secret = hashlib.sha3_256(message).digest()
        
        return ciphertext, shared_secret
    
    def decaps(self, ciphertext: bytes, secret_key: bytes) -> bytes:
        """
        Decapsulate the shared secret from a ciphertext.
        
        Args:
            ciphertext: The ciphertext to decapsulate
            secret_key: The recipient's secret key
            
        Returns:
            shared_secret: The decapsulated shared secret
            
        Algorithm:
        1. Parse secret key to get s
        2. Parse ciphertext to get (u, v)
        3. Compute message = v - s^T u (mod q)
        4. Derive shared secret from message
        """
        # Parse secret key
        s = self._bytes_to_poly_vector(secret_key, self.k)
        
        # Parse ciphertext (simplified)
        u_compressed, v_compressed = self._decode_ciphertext(ciphertext)
        
        # Decompress
        u = [self._decompress_polynomial(poly, self.du) for poly in u_compressed]
        v = self._decompress_polynomial(v_compressed, self.dv)
        
        # Compute s^T u (inner product)
        stu = [0] * self.n
        for i in range(self.k):
            product = self.ntt.multiply_polynomials(s[i], u[i])
            stu = self.poly_ring.add_poly(stu, product)
        
        # Compute message = v - s^T u (mod q)
        message_poly = []
        for i in range(self.n):
            diff = self.mod_arith.subtract(v[i], stu[i])
            # Round to nearest multiple of q/2 to recover bit
            message_bit = 1 if abs(diff - self.q // 2) < abs(diff) else 0
            message_poly.append(message_bit)
        
        # Convert polynomial back to message bytes
        message_bits = message_poly[:256]  # Take first 256 bits
        message = bits_to_bytes(message_bits)
        
        # Derive shared secret
        shared_secret = hashlib.sha3_256(message).digest()
        
        return shared_secret
    
    def _encode_ciphertext(self, u_compressed: List[List[int]], 
                          v_compressed: List[int]) -> bytes:
        """Encode compressed ciphertext components to bytes."""
        # Simplified encoding - in practice this requires careful bit packing
        result = b''
        
        # Encode u components
        for poly in u_compressed:
            for coeff in poly:
                result += coeff.to_bytes(2, 'little')
        
        # Encode v component
        for coeff in v_compressed:
            result += coeff.to_bytes(1, 'little')
        
        return result
    
    def _decode_ciphertext(self, ciphertext: bytes) -> Tuple[List[List[int]], List[int]]:
        """Decode ciphertext bytes to compressed components."""
        # Simplified decoding
        offset = 0
        
        # Decode u components
        u_compressed = []
        for _ in range(self.k):
            poly = []
            for _ in range(self.n):
                coeff = int.from_bytes(ciphertext[offset:offset+2], 'little')
                poly.append(coeff)
                offset += 2
            u_compressed.append(poly)
        
        # Decode v component
        v_compressed = []
        for _ in range(self.n):
            if offset < len(ciphertext):
                coeff = ciphertext[offset]
                v_compressed.append(coeff)
                offset += 1
            else:
                v_compressed.append(0)
        
        return u_compressed, v_compressed


class Kyber512(KyberBase):
    """Kyber-512: Post-quantum KEM with Level 1 security (equivalent to AES-128)."""
    
    def __init__(self):
        super().__init__(KyberParameters.KYBER_512)


class Kyber768(KyberBase):
    """Kyber-768: Post-quantum KEM with Level 3 security (equivalent to AES-192)."""
    
    def __init__(self):
        super().__init__(KyberParameters.KYBER_768)


class Kyber1024(KyberBase):
    """Kyber-1024: Post-quantum KEM with Level 5 security (equivalent to AES-256)."""
    
    def __init__(self):
        super().__init__(KyberParameters.KYBER_1024)


# Convenience functions for easy usage
def kyber_keygen(security_level: int = 3) -> Tuple[bytes, bytes]:
    """Generate Kyber key pair for specified security level."""
    if security_level == 1:
        kyber = Kyber512()
    elif security_level == 3:
        kyber = Kyber768()
    elif security_level == 5:
        kyber = Kyber1024()
    else:
        raise ValueError("Security level must be 1, 3, or 5")
    
    return kyber.keygen()


def kyber_encaps(public_key: bytes, security_level: int = 3) -> Tuple[bytes, bytes]:
    """Encapsulate shared secret with Kyber."""
    if security_level == 1:
        kyber = Kyber512()
    elif security_level == 3:
        kyber = Kyber768()
    elif security_level == 5:
        kyber = Kyber1024()
    else:
        raise ValueError("Security level must be 1, 3, or 5")
    
    return kyber.encaps(public_key)


def kyber_decaps(ciphertext: bytes, secret_key: bytes, 
                security_level: int = 3) -> bytes:
    """Decapsulate shared secret with Kyber."""
    if security_level == 1:
        kyber = Kyber512()
    elif security_level == 3:
        kyber = Kyber768()
    elif security_level == 5:
        kyber = Kyber1024()
    else:
        raise ValueError("Security level must be 1, 3, or 5")
    
    return kyber.decaps(ciphertext, secret_key)