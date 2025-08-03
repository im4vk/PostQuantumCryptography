"""
Number Theoretic Transform (NTT) implementation for fast polynomial multiplication.

The NTT is the discrete analog of the Fast Fourier Transform (FFT) and is
crucial for efficient implementation of lattice-based cryptography schemes
like Kyber and Dilithium.
"""

from typing import List
# import numpy as np  # Remove numpy dependency for educational implementation


class NTT:
    """
    Number Theoretic Transform for fast polynomial multiplication.
    
    This implementation uses the standard decimation-in-time radix-2 NTT
    algorithm suitable for polynomials in Z_q[X]/(X^n + 1).
    """
    
    def __init__(self, n: int, q: int, primitive_root: int):
        """
        Initialize NTT parameters.
        
        Args:
            n: Polynomial degree (must be power of 2)
            q: Modulus (must be prime with q ≡ 1 (mod 2n))
            primitive_root: Primitive 2n-th root of unity modulo q
        """
        if not self._is_power_of_2(n):
            raise ValueError("n must be a power of 2")
        
        self.n = n
        self.q = q
        self.zeta = primitive_root
        
        # Precompute powers of the primitive root
        self.powers = self._precompute_powers()
        self.inv_powers = self._precompute_inverse_powers()
        
        # Precompute n^(-1) mod q for INTT
        self.n_inv = self._mod_inverse(n, q)
    
    def _is_power_of_2(self, n: int) -> bool:
        """Check if n is a power of 2."""
        return n > 0 and (n & (n - 1)) == 0
    
    def _mod_inverse(self, a: int, m: int) -> int:
        """Compute modular inverse using extended Euclidean algorithm."""
        def extended_gcd(a: int, b: int) -> tuple:
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y
        
        gcd, x, _ = extended_gcd(a % m, m)
        if gcd != 1:
            raise ValueError(f"Modular inverse of {a} mod {m} does not exist")
        return (x % m + m) % m
    
    def _precompute_powers(self) -> List[int]:
        """Precompute powers of primitive root for forward NTT."""
        powers = [1]
        current = 1
        for i in range(1, self.n):
            current = (current * self.zeta) % self.q
            powers.append(current)
        return powers
    
    def _precompute_inverse_powers(self) -> List[int]:
        """Precompute inverse powers for inverse NTT."""
        zeta_inv = self._mod_inverse(self.zeta, self.q)
        inv_powers = [1]
        current = 1
        for i in range(1, self.n):
            current = (current * zeta_inv) % self.q
            inv_powers.append(current)
        return inv_powers
    
    def forward_ntt(self, poly: List[int]) -> List[int]:
        """
        Compute forward NTT transform.
        
        Transforms polynomial from coefficient representation to
        point-value representation for fast multiplication.
        """
        if len(poly) != self.n:
            poly = poly + [0] * (self.n - len(poly))
        
        a = poly.copy()
        
        # Bit-reverse permutation
        a = self._bit_reverse_permutation(a)
        
        # NTT computation
        length = 2
        while length <= self.n:
            for start in range(0, self.n, length):
                w = self.powers[self.n // length]
                w_n = 1
                
                for j in range(length // 2):
                    u = a[start + j]
                    v = (a[start + j + length // 2] * w_n) % self.q
                    
                    a[start + j] = (u + v) % self.q
                    a[start + j + length // 2] = (u - v) % self.q
                    
                    w_n = (w_n * w) % self.q
            
            length *= 2
        
        return a
    
    def inverse_ntt(self, ntt_poly: List[int]) -> List[int]:
        """
        Compute inverse NTT transform.
        
        Transforms from point-value representation back to
        coefficient representation.
        """
        a = ntt_poly.copy()
        
        # Bit-reverse permutation
        a = self._bit_reverse_permutation(a)
        
        # Inverse NTT computation
        length = 2
        while length <= self.n:
            for start in range(0, self.n, length):
                w = self.inv_powers[self.n // length]
                w_n = 1
                
                for j in range(length // 2):
                    u = a[start + j]
                    v = (a[start + j + length // 2] * w_n) % self.q
                    
                    a[start + j] = (u + v) % self.q
                    a[start + j + length // 2] = (u - v) % self.q
                    
                    w_n = (w_n * w) % self.q
            
            length *= 2
        
        # Scale by n^(-1)
        return [(coeff * self.n_inv) % self.q for coeff in a]
    
    def _bit_reverse_permutation(self, a: List[int]) -> List[int]:
        """Apply bit-reverse permutation to input array."""
        n = len(a)
        result = [0] * n
        
        for i in range(n):
            # Compute bit-reversed index
            rev_i = 0
            temp = i
            bits = 0
            temp_n = n
            while temp_n > 1:
                bits += 1
                temp_n //= 2
            
            for _ in range(bits):
                rev_i = (rev_i << 1) | (temp & 1)
                temp >>= 1
            
            result[rev_i] = a[i]
        
        return result
    
    def multiply_polynomials(self, a: List[int], b: List[int]) -> List[int]:
        """
        Fast polynomial multiplication using NTT.
        
        This is the main advantage of NTT - O(n log n) polynomial
        multiplication instead of O(n²) schoolbook multiplication.
        """
        # Pad polynomials to size n
        if len(a) < self.n:
            a = a + [0] * (self.n - len(a))
        if len(b) < self.n:
            b = b + [0] * (self.n - len(b))
        
        # Transform to NTT domain
        ntt_a = self.forward_ntt(a)
        ntt_b = self.forward_ntt(b)
        
        # Pointwise multiplication in NTT domain
        ntt_result = [(ntt_a[i] * ntt_b[i]) % self.q for i in range(self.n)]
        
        # Transform back to coefficient domain
        return self.inverse_ntt(ntt_result)


# Kyber-specific NTT parameters
class KyberNTT(NTT):
    """NTT implementation with Kyber-specific parameters."""
    
    def __init__(self):
        # Kyber parameters: n=256, q=3329, zeta=17
        super().__init__(n=256, q=3329, primitive_root=17)


# Example usage and validation
def validate_ntt():
    """Validate NTT implementation with simple test cases."""
    ntt = KyberNTT()
    
    # Test 1: Forward-inverse consistency
    test_poly = [1, 2, 3, 4] + [0] * 252
    ntt_result = ntt.forward_ntt(test_poly)
    recovered = ntt.inverse_ntt(ntt_result)
    
    print("NTT Validation:")
    print(f"Original:  {test_poly[:8]}...")
    print(f"Recovered: {recovered[:8]}...")
    print(f"Match: {test_poly == recovered}")
    
    # Test 2: Multiplication consistency
    a = [1, 0, 1] + [0] * 253  # X² + 1
    b = [1, 1] + [0] * 254     # X + 1
    
    # Expected result: (X² + 1)(X + 1) = X³ + X² + X + 1
    expected = [1, 1, 1, 1] + [0] * 252
    
    # NTT multiplication
    result_ntt = ntt.multiply_polynomials(a, b)
    
    print(f"\nPolynomial multiplication test:")
    print(f"Expected:  {expected[:8]}...")
    print(f"NTT result: {result_ntt[:8]}...")
    print(f"Match: {expected == result_ntt}")


if __name__ == "__main__":
    validate_ntt()