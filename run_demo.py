#!/usr/bin/env python3
"""
Comprehensive Post-Quantum Cryptography Demonstration

This is the main demonstration script that showcases all implemented PQC algorithms
in a comprehensive, educational format. It demonstrates the latest developments in
post-quantum cryptography with working implementations of NIST-standardized algorithms.

This demonstrates cutting-edge research in quantum-resistant cryptography suitable for
understanding the latest developments in the field.
"""

import sys
import os
import time
import traceback
from pathlib import Path

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def print_header(title: str, subtitle: str = ""):
    """Print a formatted header."""
    print("\n" + "="*80)
    print(f" {title}")
    if subtitle:
        print(f" {subtitle}")
    print("="*80)

def print_section(title: str):
    """Print a section header."""
    print(f"\n{'─'*60}")
    print(f" {title}")
    print("─"*60)

def demonstrate_kyber():
    """Demonstrate Kyber key encapsulation mechanism."""
    print_section("🔑 KYBER (ML-KEM) - QUANTUM-RESISTANT KEY ENCAPSULATION")
    
    try:
        from lattice.kyber import Kyber768
        
        print("\n📚 Kyber Overview:")
        print("   • NIST-standardized key encapsulation mechanism (ML-KEM)")
        print("   • Based on Module Learning With Errors (M-LWE) problem")
        print("   • Provides quantum-resistant key exchange")
        print("   • Used for establishing shared secrets")
        
        # Initialize Kyber-768 (Level 3 security)
        kyber = Kyber768()
        
        print(f"\n🔧 Kyber-768 Parameters:")
        print(f"   Module dimension: {kyber.k}")
        print(f"   Polynomial degree: {kyber.n}")
        print(f"   Modulus: {kyber.q}")
        print(f"   Security level: Level 3 (equivalent to AES-192)")
        
        # Key Generation
        print(f"\n⚡ Step 1: Key Generation")
        start_time = time.time()
        public_key, secret_key = kyber.keygen()
        keygen_time = time.time() - start_time
        
        print(f"   ✓ Generated Kyber-768 key pair in {keygen_time:.4f} seconds")
        print(f"   Public key: {len(public_key)} bytes")
        print(f"   Secret key: {len(secret_key)} bytes")
        
        # Encapsulation (Alice → Bob)
        print(f"\n📦 Step 2: Encapsulation (Alice sends to Bob)")
        start_time = time.time()
        ciphertext, shared_secret_alice = kyber.encaps(public_key)
        encaps_time = time.time() - start_time
        
        print(f"   ✓ Encapsulated shared secret in {encaps_time:.4f} seconds")
        print(f"   Ciphertext: {len(ciphertext)} bytes")
        print(f"   Shared secret: {len(shared_secret_alice)} bytes")
        
        # Decapsulation (Bob receives from Alice)
        print(f"\n🔓 Step 3: Decapsulation (Bob receives from Alice)")
        start_time = time.time()
        shared_secret_bob = kyber.decaps(ciphertext, secret_key)
        decaps_time = time.time() - start_time
        
        print(f"   ✓ Decapsulated shared secret in {decaps_time:.4f} seconds")
        
        # Verification
        if shared_secret_alice == shared_secret_bob:
            print(f"   🎉 SUCCESS! Shared secrets match perfectly")
            print(f"   Alice and Bob now have a 256-bit quantum-safe shared secret")
            return True
        else:
            print(f"   ❌ FAILURE! Shared secrets don't match")
            return False
            
    except Exception as e:
        print(f"   ❌ Error demonstrating Kyber: {e}")
        traceback.print_exc()
        return False

def demonstrate_dilithium():
    """Demonstrate Dilithium digital signatures."""
    print_section("✍️ DILITHIUM (ML-DSA) - QUANTUM-RESISTANT DIGITAL SIGNATURES")
    
    try:
        from lattice.dilithium import Dilithium3
        
        print("\n📚 Dilithium Overview:")
        print("   • NIST-standardized digital signature algorithm (ML-DSA)")
        print("   • Based on Module-LWE and Module-SIS problems")
        print("   • Provides quantum-resistant authentication")
        print("   • Ensures message integrity and non-repudiation")
        
        # Initialize Dilithium3 (Level 3 security)
        dilithium = Dilithium3()
        
        print(f"\n🔧 Dilithium3 Parameters:")
        print(f"   Matrix dimension: {dilithium.k}×{dilithium.l}")
        print(f"   Polynomial degree: {dilithium.n}")
        print(f"   Modulus: {dilithium.q}")
        print(f"   Security level: Level 3 (192-bit security)")
        
        # Test message
        message = b"Welcome to the post-quantum future! This message is signed with Dilithium."
        print(f"\n📄 Test Message:")
        print(f'   "{message.decode()}"')
        
        # Key Generation
        print(f"\n⚡ Step 1: Key Generation")
        start_time = time.time()
        public_key, secret_key = dilithium.keygen()
        keygen_time = time.time() - start_time
        
        print(f"   ✓ Generated Dilithium3 key pair in {keygen_time:.4f} seconds")
        print(f"   Public key: {len(public_key)} bytes")
        print(f"   Secret key: {len(secret_key)} bytes")
        
        # Signing
        print(f"\n✍️ Step 2: Digital Signature Generation")
        start_time = time.time()
        signature = dilithium.sign(message, secret_key)
        sign_time = time.time() - start_time
        
        print(f"   ✓ Generated signature in {sign_time:.4f} seconds")
        print(f"   Signature size: {len(signature)} bytes")
        
        # Verification (Correct)
        print(f"\n🔍 Step 3: Signature Verification (Valid)")
        start_time = time.time()
        is_valid = dilithium.verify(message, signature, public_key)
        verify_time = time.time() - start_time
        
        print(f"   ✓ Verified signature in {verify_time:.4f} seconds")
        
        if is_valid:
            print(f"   🎉 SUCCESS! Signature is VALID")
            print(f"   Message authenticity and integrity confirmed")
        else:
            print(f"   ❌ FAILURE! Signature is INVALID")
            return False
        
        # Verification (Tampered) 
        print(f"\n🔍 Step 4: Signature Verification (Tampered Message)")
        tampered_message = message.replace(b"Welcome", b"Goodbye")
        is_tampered_valid = dilithium.verify(tampered_message, signature, public_key)
        
        if not is_tampered_valid:
            print(f"   ✅ CORRECT! Tampered message signature is INVALID")
            print(f"   Signature algorithm correctly detected tampering")
            return True
        else:
            print(f"   ❌ FAILURE! Tampered message signature incorrectly validated")
            return False
            
    except Exception as e:
        print(f"   ❌ Error demonstrating Dilithium: {e}")
        traceback.print_exc()
        return False

def demonstrate_ntt():
    """Demonstrate Number Theoretic Transform."""
    print_section("⚡ NUMBER THEORETIC TRANSFORM - FAST POLYNOMIAL ARITHMETIC")
    
    try:
        from utils.ntt import KyberNTT
        
        print("\n📚 NTT Overview:")
        print("   • Fast polynomial multiplication using Number Theoretic Transform")
        print("   • Discrete analog of Fast Fourier Transform (FFT)")
        print("   • Reduces O(n²) multiplication to O(n log n)")
        print("   • Critical for efficient lattice-based cryptography")
        
        ntt = KyberNTT()
        
        print(f"\n🔧 NTT Parameters:")
        print(f"   Polynomial degree: {ntt.n}")
        print(f"   Modulus: {ntt.q}")
        print(f"   Primitive root: {ntt.zeta}")
        
        # Test polynomials
        a = [1, 0, 1] + [0] * 253  # X² + 1
        b = [1, 1] + [0] * 254     # X + 1
        
        print(f"\n📐 Test Case: (X² + 1) × (X + 1)")
        print(f"   Expected result: X³ + X² + X + 1")
        
        # NTT multiplication
        start_time = time.time()
        result = ntt.multiply_polynomials(a, b)
        ntt_time = time.time() - start_time
        
        print(f"   ✓ NTT multiplication completed in {ntt_time:.6f} seconds")
        
        # Check result
        expected = [1, 1, 1, 1] + [0] * 252
        if result == expected:
            print(f"   🎉 SUCCESS! NTT multiplication correct")
            print(f"   Result coefficients: [{', '.join(map(str, result[:8]))}...]")
            return True
        else:
            print(f"   ❌ FAILURE! NTT multiplication incorrect")
            return False
            
    except Exception as e:
        print(f"   ❌ Error demonstrating NTT: {e}")
        traceback.print_exc()
        return False

def demonstrate_lattice_math():
    """Demonstrate lattice mathematical utilities."""
    print_section("🧮 LATTICE MATHEMATICS - FUNDAMENTAL OPERATIONS")
    
    try:
        from utils.math_utils import LatticeUtils, PolynomialRing, ModularArithmetic
        
        print("\n📚 Lattice Math Overview:")
        print("   • Polynomial ring operations in ℤq[X]/(X^n + 1)")
        print("   • Centered binomial distribution sampling")
        print("   • Compression and decompression functions")
        print("   • Modular arithmetic utilities")
        
        # Initialize utilities
        lattice_utils = LatticeUtils()
        poly_ring = PolynomialRing(256, 3329)
        mod_arith = ModularArithmetic(3329)
        
        # Test centered binomial distribution
        print(f"\n🎲 Centered Binomial Distribution (η=3):")
        samples = lattice_utils.centered_binomial_distribution(3, 16)
        print(f"   Sample: [{', '.join(map(str, samples))}]")
        print(f"   Range: [{min(samples)}, {max(samples)}] (expected: [-3, 3])")
        
        # Test polynomial arithmetic
        print(f"\n🔢 Polynomial Ring Arithmetic:")
        a = [1, 2, 3, 4]
        b = [2, 1, 0, 1]
        sum_poly = poly_ring.add_poly(a, b)
        print(f"   {a} + {b} = {sum_poly[:4]}")
        
        # Test compression
        print(f"\n📦 Compression/Decompression:")
        test_val = 1664  # Half of q
        compressed = lattice_utils.compress(test_val, 3329, 10)
        decompressed = lattice_utils.decompress(compressed, 3329, 10)
        print(f"   Original: {test_val}")
        print(f"   Compressed: {compressed} (10 bits)")
        print(f"   Decompressed: {decompressed}")
        print(f"   Error: {abs(test_val - decompressed)}")
        
        if abs(test_val - decompressed) <= 3329 // (2**11):
            print(f"   ✅ Compression within acceptable error bounds")
            return True
        else:
            print(f"   ❌ Compression error too large")
            return False
            
    except Exception as e:
        print(f"   ❌ Error demonstrating lattice math: {e}")
        traceback.print_exc()
        return False

def run_performance_benchmark():
    """Run a quick performance benchmark."""
    print_section("🚀 PERFORMANCE BENCHMARK - ALGORITHM SPEED ANALYSIS")
    
    try:
        from lattice.kyber import Kyber512
        from lattice.dilithium import Dilithium2
        
        print("\n📊 Quick Performance Test (3 iterations each):")
        
        # Kyber-512 benchmark
        kyber = Kyber512()
        print(f"\n   Kyber-512:")
        
        # Time key generation
        times = []
        for _ in range(3):
            start = time.time()
            pk, sk = kyber.keygen()
            times.append(time.time() - start)
        avg_keygen = sum(times) / len(times)
        print(f"     Key Generation: {avg_keygen:.4f}s avg")
        
        # Time encapsulation
        times = []
        for _ in range(3):
            start = time.time()
            ct, ss = kyber.encaps(pk)
            times.append(time.time() - start)
        avg_encaps = sum(times) / len(times)
        print(f"     Encapsulation:  {avg_encaps:.4f}s avg")
        
        # Time decapsulation
        times = []
        for _ in range(3):
            start = time.time()
            ss2 = kyber.decaps(ct, sk)
            times.append(time.time() - start)
        avg_decaps = sum(times) / len(times)
        print(f"     Decapsulation:  {avg_decaps:.4f}s avg")
        
        # Dilithium2 benchmark
        dilithium = Dilithium2()
        message = b"Performance test message"
        print(f"\n   Dilithium2:")
        
        # Time key generation
        times = []
        for _ in range(3):
            start = time.time()
            pk, sk = dilithium.keygen()
            times.append(time.time() - start)
        avg_keygen = sum(times) / len(times)
        print(f"     Key Generation: {avg_keygen:.4f}s avg")
        
        # Time signing
        times = []
        for _ in range(3):
            start = time.time()
            sig = dilithium.sign(message, sk)
            times.append(time.time() - start)
        avg_sign = sum(times) / len(times)
        print(f"     Signing:        {avg_sign:.4f}s avg")
        
        # Time verification
        times = []
        for _ in range(3):
            start = time.time()
            valid = dilithium.verify(message, sig, pk)
            times.append(time.time() - start)
        avg_verify = sum(times) / len(times)
        print(f"     Verification:   {avg_verify:.4f}s avg")
        
        print(f"\n   📈 Performance Notes:")
        print(f"     • This is an educational implementation")
        print(f"     • Production libraries (liboqs) are 10-100x faster")
        print(f"     • Hardware acceleration can provide 1000x speedup")
        
        return True
        
    except Exception as e:
        print(f"   ❌ Error running performance benchmark: {e}")
        traceback.print_exc()
        return False

def show_security_analysis():
    """Show security analysis information."""
    print_section("🛡️ SECURITY ANALYSIS - QUANTUM THREAT RESISTANCE")
    
    print("\n🔬 Mathematical Security Foundation:")
    print("   • Kyber: Module Learning With Errors (M-LWE)")
    print("   • Dilithium: M-LWE + Module Short Integer Solution (M-SIS)")
    print("   • Based on well-studied lattice problems")
    print("   • Worst-case to average-case reductions")
    
    print("\n📊 Security Levels vs Classical Cryptography:")
    print("   ┌─────────────┬──────────────┬──────────────┬─────────────┐")
    print("   │ PQC Level   │ Classical    │ Quantum      │ Equivalent  │")
    print("   │             │ Security     │ Security     │ AES         │")
    print("   ├─────────────┼──────────────┼──────────────┼─────────────┤")
    print("   │ Level 1     │ 2^128 ops    │ 2^64 ops     │ AES-128     │")
    print("   │ Level 3     │ 2^192 ops    │ 2^96 ops     │ AES-192     │")
    print("   │ Level 5     │ 2^256 ops    │ 2^128 ops    │ AES-256     │")
    print("   └─────────────┴──────────────┴──────────────┴─────────────┘")
    
    print("\n⚡ Quantum Threat Analysis:")
    print("   • Shor's Algorithm: Breaks RSA, ECC in polynomial time")
    print("   • Grover's Algorithm: Provides only √2 speedup on symmetric crypto")
    print("   • Lattice Problems: No known efficient quantum algorithms")
    print("   • Timeline: Large quantum computers expected in 10-30 years")
    
    print("\n🔐 Why Post-Quantum Cryptography Now:")
    print("   • Harvest Now, Decrypt Later attacks")
    print("   • Long-term data protection requirements")
    print("   • Infrastructure migration time (years to decades)")
    print("   • NIST standardization provides confidence")
    
    return True

def show_research_context():
    """Show research context and latest developments."""
    print_section("🔬 RESEARCH CONTEXT - LATEST PQC DEVELOPMENTS")
    
    print("\n📚 NIST Post-Quantum Cryptography Standardization:")
    print("   • Round 1 (2017): 69 submissions received")
    print("   • Round 2 (2019): 26 candidates advanced")
    print("   • Round 3 (2020): 15 candidates selected")
    print("   • Final (2024): 4 algorithms standardized")
    
    print("\n🏆 NIST-Standardized Algorithms (2024):")
    print("   • ML-KEM (Kyber): Key Encapsulation Mechanism")
    print("   • ML-DSA (Dilithium): Digital Signature Algorithm")
    print("   • SLH-DSA (SPHINCS+): Hash-Based Signatures")
    print("   • (FALCON): Compact Lattice Signatures")
    
    print("\n🔬 Active Research Areas:")
    print("   • Isogeny-based cryptography (SIDH vulnerabilities)")
    print("   • Code-based cryptography (McEliece variants)")
    print("   • Multivariate cryptography (Rainbow, HFE)")
    print("   • Hash-based signatures (XMSS, LMS)")
    
    print("\n🚀 Implementation Innovations:")
    print("   • Constant-time implementations")
    print("   • Side-channel resistance")
    print("   • Hardware acceleration")
    print("   • Hybrid classical-PQC systems")
    
    print("\n🌐 Real-World Deployment:")
    print("   • TLS 1.3 post-quantum extensions")
    print("   • VPN implementations (WireGuard, etc.)")
    print("   • Blockchain integration")
    print("   • Government and enterprise adoption")
    
    return True

def main():
    """Main demonstration function."""
    print_header("POST-QUANTUM CRYPTOGRAPHY COMPREHENSIVE DEMONSTRATION",
                 "Latest Developments in Quantum-Resistant Cryptography")
    
    print("\n🌟 Welcome to the future of cryptography!")
    print("This demonstration showcases cutting-edge post-quantum cryptographic algorithms")
    print("based on the latest NIST standards and research developments.")
    
    print(f"\n📋 What you'll see:")
    print(f"   1. Kyber (ML-KEM) - Quantum-resistant key encapsulation")
    print(f"   2. Dilithium (ML-DSA) - Quantum-resistant digital signatures")
    print(f"   3. Mathematical foundations and optimizations")
    print(f"   4. Performance analysis and security assessment")
    print(f"   5. Research context and future developments")
    
    # Track results
    results = []
    
    # Run demonstrations
    print_header("ALGORITHM DEMONSTRATIONS")
    results.append(("Kyber KEM", demonstrate_kyber()))
    results.append(("Dilithium Signatures", demonstrate_dilithium()))
    results.append(("NTT Mathematics", demonstrate_ntt()))
    results.append(("Lattice Utilities", demonstrate_lattice_math()))
    
    # Performance and analysis
    print_header("PERFORMANCE AND SECURITY ANALYSIS")
    results.append(("Performance Benchmark", run_performance_benchmark()))
    results.append(("Security Analysis", show_security_analysis()))
    results.append(("Research Context", show_research_context()))
    
    # Final summary
    print_header("DEMONSTRATION SUMMARY")
    
    successful = sum(1 for _, success in results if success)
    total = len(results)
    
    print(f"\n📊 Results Summary:")
    for name, success in results:
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"   {status} {name}")
    
    success_rate = (successful / total) * 100
    print(f"\n🎯 Overall Success Rate: {successful}/{total} ({success_rate:.1f}%)")
    
    if successful == total:
        print(f"\n🎉 COMPLETE SUCCESS!")
        print(f"All post-quantum cryptography demonstrations passed!")
        print(f"You now have a comprehensive understanding of:")
        print(f"   • Latest NIST-standardized PQC algorithms")
        print(f"   • Mathematical foundations and security properties")
        print(f"   • Implementation techniques and optimizations")
        print(f"   • Performance characteristics and trade-offs")
        print(f"   • Current research directions and future developments")
    else:
        print(f"\n⚠️ Some demonstrations failed.")
        print(f"This may be due to implementation limitations or environment issues.")
    
    print(f"\n🚀 Next Steps:")
    print(f"   • Explore the source code in src/ directory")
    print(f"   • Read the detailed documentation in docs/")
    print(f"   • Run comprehensive tests: python tests/test_kyber.py")
    print(f"   • Try performance benchmarks: python examples/benchmarks.py")
    print(f"   • Integrate with real applications and protocols")
    
    print(f"\n📚 Educational Resources:")
    print(f"   • docs/lattice_theory.md - Mathematical foundations")
    print(f"   • docs/security_analysis.md - Security properties")
    print(f"   • examples/ - Individual algorithm demonstrations")
    print(f"   • NIST PQC standards and research papers")
    
    print(f"\n🔮 The Future is Quantum-Safe!")
    print(f"You're now equipped with knowledge of the cryptographic algorithms")
    print(f"that will secure our digital future against quantum threats.")
    
    return successful == total

if __name__ == "__main__":
    try:
        success = main()
        sys.exit(0 if success else 1)
    except KeyboardInterrupt:
        print(f"\n\n⏹️ Demonstration interrupted by user.")
        sys.exit(1)
    except Exception as e:
        print(f"\n\n❌ Unexpected error: {e}")
        traceback.print_exc()
        sys.exit(1)