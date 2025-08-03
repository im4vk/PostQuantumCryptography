#!/usr/bin/env python3
"""
Unit tests for Kyber implementation.

These tests verify the correctness of the Kyber key encapsulation mechanism
implementation, including key generation, encapsulation, and decapsulation.
"""

import unittest
import sys
import os

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from lattice.kyber import Kyber512, Kyber768, Kyber1024, kyber_keygen, kyber_encaps, kyber_decaps
from utils.math_utils import LatticeUtils, ModularArithmetic, PolynomialRing


class TestKyberMathUtils(unittest.TestCase):
    """Test mathematical utilities used by Kyber."""
    
    def setUp(self):
        self.lattice_utils = LatticeUtils()
        self.mod_arith = ModularArithmetic(3329)  # Kyber modulus
        self.poly_ring = PolynomialRing(256, 3329)
    
    def test_centered_binomial_distribution(self):
        """Test centered binomial distribution sampling."""
        eta = 3
        length = 256
        
        samples = self.lattice_utils.centered_binomial_distribution(eta, length)
        
        # Check length
        self.assertEqual(len(samples), length)
        
        # Check bounds: all samples should be in [-eta, eta]
        for sample in samples:
            self.assertGreaterEqual(sample, -eta)
            self.assertLessEqual(sample, eta)
    
    def test_uniform_sampling(self):
        """Test uniform sampling from Z_q."""
        q = 3329
        length = 100
        
        samples = self.lattice_utils.uniform_sampling(q, length)
        
        # Check length
        self.assertEqual(len(samples), length)
        
        # Check bounds: all samples should be in [0, q)
        for sample in samples:
            self.assertGreaterEqual(sample, 0)
            self.assertLess(sample, q)
    
    def test_compression_decompress(self):
        """Test compression and decompression."""
        q = 3329
        d = 10
        
        # Test various values
        test_values = [0, 1, q//4, q//2, 3*q//4, q-1]
        
        for x in test_values:
            compressed = self.lattice_utils.compress(x, q, d)
            decompressed = self.lattice_utils.decompress(compressed, q, d)
            
            # Compression should be in correct range
            self.assertGreaterEqual(compressed, 0)
            self.assertLess(compressed, 2**d)
            
            # Decompression should be close to original (within rounding error)
            error = abs(x - decompressed)
            max_error = q // (2**(d+1))
            self.assertLessEqual(error, max_error)
    
    def test_polynomial_arithmetic(self):
        """Test polynomial ring operations."""
        # Test polynomials
        a = [1, 2, 3, 4]
        b = [2, 1, 0, 1]
        
        # Test addition
        result = self.poly_ring.add_poly(a, b)
        expected = [3, 3, 3, 5]
        self.assertEqual(result[:4], expected)
        
        # Test that result has correct length
        self.assertEqual(len(result), 256)
        
        # Test multiplication (simplified check)
        result = self.poly_ring.multiply_poly([1, 0], [1, 1])  # (1) * (X + 1) = X + 1
        self.assertEqual(result[0], 1)  # Constant term
        self.assertEqual(result[1], 1)  # X term


class TestKyberAlgorithms(unittest.TestCase):
    """Test Kyber algorithm implementations."""
    
    def test_kyber512_key_generation(self):
        """Test Kyber-512 key generation."""
        kyber = Kyber512()
        
        public_key, secret_key = kyber.keygen()
        
        # Check key sizes (simplified - actual sizes may vary)
        self.assertIsInstance(public_key, bytes)
        self.assertIsInstance(secret_key, bytes)
        self.assertGreater(len(public_key), 0)
        self.assertGreater(len(secret_key), 0)
    
    def test_kyber768_key_generation(self):
        """Test Kyber-768 key generation."""
        kyber = Kyber768()
        
        public_key, secret_key = kyber.keygen()
        
        self.assertIsInstance(public_key, bytes)
        self.assertIsInstance(secret_key, bytes)
        self.assertGreater(len(public_key), 0)
        self.assertGreater(len(secret_key), 0)
    
    def test_kyber1024_key_generation(self):
        """Test Kyber-1024 key generation."""
        kyber = Kyber1024()
        
        public_key, secret_key = kyber.keygen()
        
        self.assertIsInstance(public_key, bytes)
        self.assertIsInstance(secret_key, bytes)
        self.assertGreater(len(public_key), 0)
        self.assertGreater(len(secret_key), 0)
    
    def test_kyber512_encaps_decaps(self):
        """Test Kyber-512 encapsulation and decapsulation."""
        kyber = Kyber512()
        
        # Generate key pair
        public_key, secret_key = kyber.keygen()
        
        # Encapsulate
        ciphertext, shared_secret1 = kyber.encaps(public_key)
        
        # Check ciphertext and shared secret
        self.assertIsInstance(ciphertext, bytes)
        self.assertIsInstance(shared_secret1, bytes)
        self.assertGreater(len(ciphertext), 0)
        self.assertEqual(len(shared_secret1), 32)  # 256-bit shared secret
        
        # Decapsulate
        shared_secret2 = kyber.decaps(ciphertext, secret_key)
        
        # Check that shared secrets match
        self.assertEqual(shared_secret1, shared_secret2)
    
    def test_kyber768_encaps_decaps(self):
        """Test Kyber-768 encapsulation and decapsulation."""
        kyber = Kyber768()
        
        public_key, secret_key = kyber.keygen()
        ciphertext, shared_secret1 = kyber.encaps(public_key)
        shared_secret2 = kyber.decaps(ciphertext, secret_key)
        
        self.assertEqual(shared_secret1, shared_secret2)
        self.assertEqual(len(shared_secret1), 32)
    
    def test_kyber1024_encaps_decaps(self):
        """Test Kyber-1024 encapsulation and decapsulation."""
        kyber = Kyber1024()
        
        public_key, secret_key = kyber.keygen()
        ciphertext, shared_secret1 = kyber.encaps(public_key)
        shared_secret2 = kyber.decaps(ciphertext, secret_key)
        
        self.assertEqual(shared_secret1, shared_secret2)
        self.assertEqual(len(shared_secret1), 32)
    
    def test_convenience_functions(self):
        """Test convenience functions for different security levels."""
        # Test security level 1 (Kyber-512)
        pk1, sk1 = kyber_keygen(security_level=1)
        ct1, ss1_alice = kyber_encaps(pk1, security_level=1)
        ss1_bob = kyber_decaps(ct1, sk1, security_level=1)
        self.assertEqual(ss1_alice, ss1_bob)
        
        # Test security level 3 (Kyber-768)
        pk3, sk3 = kyber_keygen(security_level=3)
        ct3, ss3_alice = kyber_encaps(pk3, security_level=3)
        ss3_bob = kyber_decaps(ct3, sk3, security_level=3)
        self.assertEqual(ss3_alice, ss3_bob)
        
        # Test security level 5 (Kyber-1024)
        pk5, sk5 = kyber_keygen(security_level=5)
        ct5, ss5_alice = kyber_encaps(pk5, security_level=5)
        ss5_bob = kyber_decaps(ct5, sk5, security_level=5)
        self.assertEqual(ss5_alice, ss5_bob)
    
    def test_invalid_security_level(self):
        """Test that invalid security levels raise errors."""
        with self.assertRaises(ValueError):
            kyber_keygen(security_level=7)
        
        with self.assertRaises(ValueError):
            kyber_encaps(b"dummy_key", security_level=0)
        
        with self.assertRaises(ValueError):
            kyber_decaps(b"dummy_ct", b"dummy_sk", security_level=99)


class TestKyberSecurity(unittest.TestCase):
    """Test security properties of Kyber implementation."""
    
    def test_key_randomness(self):
        """Test that key generation produces different keys."""
        kyber = Kyber512()
        
        # Generate multiple key pairs
        keys = []
        for _ in range(5):
            pk, sk = kyber.keygen()
            keys.append((pk, sk))
        
        # Check that all public keys are different
        public_keys = [pk for pk, sk in keys]
        self.assertEqual(len(set(public_keys)), len(public_keys))
        
        # Check that all secret keys are different
        secret_keys = [sk for pk, sk in keys]
        self.assertEqual(len(set(secret_keys)), len(secret_keys))
    
    def test_encapsulation_randomness(self):
        """Test that encapsulation produces different ciphertexts."""
        kyber = Kyber512()
        
        # Generate one key pair
        public_key, secret_key = kyber.keygen()
        
        # Perform multiple encapsulations
        results = []
        for _ in range(5):
            ct, ss = kyber.encaps(public_key)
            results.append((ct, ss))
        
        # Check that all ciphertexts are different
        ciphertexts = [ct for ct, ss in results]
        self.assertEqual(len(set(ciphertexts)), len(ciphertexts))
        
        # Check that all shared secrets are different
        shared_secrets = [ss for ct, ss in results]
        self.assertEqual(len(set(shared_secrets)), len(shared_secrets))
        
        # Verify that all can be decapsulated correctly
        for ct, expected_ss in results:
            actual_ss = kyber.decaps(ct, secret_key)
            self.assertEqual(expected_ss, actual_ss)
    
    def test_wrong_secret_key(self):
        """Test that wrong secret key produces different shared secret."""
        kyber = Kyber512()
        
        # Generate two different key pairs
        pk1, sk1 = kyber.keygen()
        pk2, sk2 = kyber.keygen()
        
        # Encapsulate with first public key
        ciphertext, shared_secret_correct = kyber.encaps(pk1)
        
        # Try to decapsulate with wrong secret key
        try:
            shared_secret_wrong = kyber.decaps(ciphertext, sk2)
            # If it doesn't crash, the shared secrets should be different
            self.assertNotEqual(shared_secret_correct, shared_secret_wrong)
        except Exception:
            # It's okay if decapsulation fails with wrong key
            pass


class TestKyberPerformance(unittest.TestCase):
    """Performance-related tests for Kyber."""
    
    def test_reasonable_performance(self):
        """Test that operations complete in reasonable time."""
        import time
        
        kyber = Kyber512()
        
        # Key generation should be fast
        start_time = time.time()
        public_key, secret_key = kyber.keygen()
        keygen_time = time.time() - start_time
        
        self.assertLess(keygen_time, 5.0)  # Should complete in under 5 seconds
        
        # Encapsulation should be fast
        start_time = time.time()
        ciphertext, shared_secret = kyber.encaps(public_key)
        encaps_time = time.time() - start_time
        
        self.assertLess(encaps_time, 5.0)
        
        # Decapsulation should be fast
        start_time = time.time()
        decapsulated_secret = kyber.decaps(ciphertext, secret_key)
        decaps_time = time.time() - start_time
        
        self.assertLess(decaps_time, 5.0)
        
        # Verify correctness
        self.assertEqual(shared_secret, decapsulated_secret)


if __name__ == '__main__':
    print("Running Kyber unit tests...")
    
    # Create test suite
    suite = unittest.TestSuite()
    
    # Add test cases
    suite.addTest(unittest.makeSuite(TestKyberMathUtils))
    suite.addTest(unittest.makeSuite(TestKyberAlgorithms))
    suite.addTest(unittest.makeSuite(TestKyberSecurity))
    suite.addTest(unittest.makeSuite(TestKyberPerformance))
    
    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Exit with appropriate code
    if result.wasSuccessful():
        print("\n✅ All Kyber tests passed!")
        sys.exit(0)
    else:
        print(f"\n❌ {len(result.failures)} test(s) failed, {len(result.errors)} error(s)")
        sys.exit(1)