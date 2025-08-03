#!/usr/bin/env python3
"""
Dilithium Digital Signature Algorithm Demonstration

This demo showcases the Dilithium post-quantum digital signature algorithm,
demonstrating key generation, signing, and verification.

Dilithium is one of the NIST-standardized post-quantum cryptographic algorithms
designed to provide digital signatures that resist attacks from quantum computers.
"""

import sys
import os
import time
import binascii

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from lattice.dilithium import (
    Dilithium2, Dilithium3, Dilithium5, 
    dilithium_keygen, dilithium_sign, dilithium_verify
)


def print_separator(title: str):
    """Print a formatted separator with title."""
    print("\n" + "="*60)
    print(f" {title.upper()}")
    print("="*60)


def print_hex_data(data: bytes, label: str, max_bytes: int = 32):
    """Print hex representation of data with label."""
    hex_str = binascii.hexlify(data).decode('ascii')
    if len(data) > max_bytes:
        preview = hex_str[:max_bytes*2]
        print(f"{label}: {preview}... ({len(data)} bytes total)")
    else:
        print(f"{label}: {hex_str}")


def demonstrate_dilithium_algorithm(security_level: int, algorithm_name: str):
    """Demonstrate Dilithium signatures for a specific security level."""
    print_separator(f"Dilithium {algorithm_name} - Security Level {security_level}")
    
    print(f"\n🔏 {algorithm_name} provides quantum-resistant digital signatures")
    print(f"   Security Level: {security_level}")
    print(f"   Based on: Module Learning With Errors (M-LWE) and Module-SIS problems")
    
    # Initialize the algorithm
    if security_level == 2:
        dilithium = Dilithium2()
    elif security_level == 3:
        dilithium = Dilithium3()
    elif security_level == 5:
        dilithium = Dilithium5()
    
    print(f"\n📋 Algorithm Parameters:")
    print(f"   Matrix dimension (k×l): {dilithium.k}×{dilithium.l}")
    print(f"   Polynomial degree (n): {dilithium.n}")
    print(f"   Modulus (q): {dilithium.q}")
    print(f"   Secret bound (η): {dilithium.eta}")
    print(f"   Challenge weight (τ): {dilithium.tau}")
    print(f"   Signature bound (β): {dilithium.beta}")
    
    # Step 1: Key Generation
    print(f"\n🔑 Step 1: Key Generation")
    start_time = time.time()
    
    public_key, secret_key = dilithium.keygen()
    
    keygen_time = time.time() - start_time
    print(f"   ✓ Key pair generated in {keygen_time:.4f} seconds")
    print(f"   Public key size: {len(public_key)} bytes")
    print(f"   Secret key size: {len(secret_key)} bytes")
    
    print_hex_data(public_key, "   Public Key", 16)
    print_hex_data(secret_key, "   Secret Key", 16)
    
    # Prepare test message
    test_message = b"Hello, Post-Quantum World! This message is signed with Dilithium."
    print(f"\n📝 Test Message:")
    print(f"   \"{test_message.decode('ascii')}\"")
    print(f"   Message size: {len(test_message)} bytes")
    
    # Step 2: Signing
    print(f"\n✍️  Step 2: Digital Signature Generation")
    print(f"   Alice signs the message with her secret key...")
    
    start_time = time.time()
    signature = dilithium.sign(test_message, secret_key)
    signing_time = time.time() - start_time
    
    print(f"   ✓ Signature generated in {signing_time:.4f} seconds")
    print(f"   Signature size: {len(signature)} bytes")
    
    print_hex_data(signature, "   Signature", 16)
    
    # Step 3: Verification (Correct signature)
    print(f"\n🔍 Step 3: Signature Verification (Valid)")
    print(f"   Bob verifies Alice's signature...")
    
    start_time = time.time()
    is_valid = dilithium.verify(test_message, signature, public_key)
    verification_time = time.time() - start_time
    
    print(f"   ✓ Verification completed in {verification_time:.4f} seconds")
    
    if is_valid:
        print(f"   🎉 SUCCESS! Signature is VALID")
        print(f"   The message authenticity and integrity are confirmed")
    else:
        print(f"   ❌ ERROR! Signature is INVALID")
    
    # Step 4: Verification (Tampered message)
    print(f"\n🔍 Step 4: Signature Verification (Tampered Message)")
    tampered_message = test_message.replace(b"Hello", b"Hola!")
    print(f"   Verifying signature with tampered message...")
    print(f"   Tampered: \"{tampered_message.decode('ascii')}\"")
    
    start_time = time.time()
    is_tampered_valid = dilithium.verify(tampered_message, signature, public_key)
    tampered_verification_time = time.time() - start_time
    
    print(f"   ✓ Verification completed in {tampered_verification_time:.4f} seconds")
    
    if not is_tampered_valid:
        print(f"   ✅ CORRECT! Tampered signature is INVALID")
        print(f"   The signature algorithm correctly detected tampering")
    else:
        print(f"   ❌ ERROR! Tampered signature incorrectly validated")
    
    # Step 5: Verification (Wrong signature)
    print(f"\n🔍 Step 5: Signature Verification (Wrong Signature)")
    wrong_signature = bytearray(signature)
    wrong_signature[0] = (wrong_signature[0] + 1) % 256  # Flip one bit
    print(f"   Verifying with corrupted signature...")
    
    is_wrong_valid = dilithium.verify(test_message, bytes(wrong_signature), public_key)
    
    if not is_wrong_valid:
        print(f"   ✅ CORRECT! Corrupted signature is INVALID")
        print(f"   The signature algorithm correctly rejected invalid signature")
    else:
        print(f"   ❌ ERROR! Corrupted signature incorrectly validated")
    
    # Performance Summary
    print(f"\n⚡ Performance Summary:")
    total_time = keygen_time + signing_time + verification_time
    print(f"   Key Generation: {keygen_time:.4f}s")
    print(f"   Signing:        {signing_time:.4f}s")
    print(f"   Verification:   {verification_time:.4f}s")
    print(f"   Total Time:     {total_time:.4f}s")
    
    return is_valid and not is_tampered_valid and not is_wrong_valid


def demonstrate_signature_properties():
    """Demonstrate key properties of digital signatures."""
    print_separator("Digital Signature Properties")
    
    print("\n🔐 Digital Signatures provide three key security properties:")
    print("   1. 🔒 AUTHENTICATION - Verify who signed the message")
    print("   2. 🛡️  INTEGRITY - Detect any tampering with the message")  
    print("   3. 🚫 NON-REPUDIATION - Signer cannot deny signing")
    
    print("\n🌐 Post-Quantum vs Classical Signatures:")
    print("   ┌─────────────────┬─────────────────┬─────────────────┐")
    print("   │ Property        │ Classical (RSA) │ Post-Quantum    │")
    print("   ├─────────────────┼─────────────────┼─────────────────┤")
    print("   │ Quantum Safe    │ ❌ Vulnerable   │ ✅ Resistant    │")
    print("   │ Key Size        │ 2048-4096 bits  │ ~1KB-3KB        │")
    print("   │ Signature Size  │ 256-512 bytes   │ ~2KB-5KB        │")
    print("   │ Speed           │ ⚡ Fast         │ 🐌 Moderate     │")
    print("   │ Maturity        │ 🏆 Proven       │ 🧪 Emerging     │")
    print("   └─────────────────┴─────────────────┴─────────────────┘")


def demonstrate_use_cases():
    """Show practical use cases for post-quantum signatures."""
    print_separator("Practical Use Cases")
    
    print("\n🌍 Real-World Applications of Post-Quantum Signatures:")
    
    print("\n💼 1. Software Distribution")
    print("   • Sign software packages and updates")
    print("   • Verify authenticity before installation")
    print("   • Protect against supply chain attacks")
    
    print("\n🏛️  2. Legal and Financial Documents")
    print("   • Digital contracts and agreements")
    print("   • Financial transactions and records")
    print("   • Regulatory compliance documentation")
    
    print("\n🌐 3. Internet Infrastructure")
    print("   • TLS certificate signing")
    print("   • DNS security (DNSSEC)")
    print("   • Email signatures (S/MIME)")
    
    print("\n🏥 4. Critical Infrastructure")
    print("   • Medical device firmware")
    print("   • Industrial control systems")
    print("   • Autonomous vehicle communications")
    
    print("\n🔮 5. Long-term Archives")
    print("   • Historical document preservation")
    print("   • Long-term data integrity")
    print("   • Future-proof digital signatures")


def demonstrate_mathematical_foundation():
    """Explain the mathematical foundation of Dilithium."""
    print_separator("Mathematical Foundation")
    
    print("\n🧮 Dilithium is based on lattice problems:")
    print("   • Module Learning With Errors (M-LWE)")
    print("   • Module Short Integer Solution (M-SIS)")
    
    print("\n📐 Key Mathematical Components:")
    print("   1. Polynomial Ring: ℤq[X]/(X^n + 1) where n = 256")
    print("   2. Module Structure: Vectors of polynomials")
    print("   3. Error Sampling: Small coefficients from discrete distributions")
    print("   4. Rejection Sampling: Ensure signature security")
    
    print("\n🔍 Security Intuition:")
    print("   • Hard to find short vectors in high-dimensional lattices")
    print("   • Adding noise makes the problem even harder")
    print("   • Quantum algorithms don't provide exponential speedup")
    
    print("\n⚡ Efficiency Techniques:")
    print("   • Number Theoretic Transform (NTT) for fast multiplication")
    print("   • Modular compression to reduce signature size")
    print("   • Optimized parameter sets for different security levels")


def run_comprehensive_demo():
    """Run the complete Dilithium demonstration."""
    print("🚀 DILITHIUM POST-QUANTUM DIGITAL SIGNATURES DEMO")
    print("=" * 65)
    print("Welcome to the comprehensive Dilithium (ML-DSA) demonstration!")
    print("This demo showcases NIST-standardized post-quantum signatures.")
    
    # Test different security levels
    results = []
    
    try:
        # Dilithium2 (Level 2)
        success = demonstrate_dilithium_algorithm(2, "Dilithium2")
        results.append(("Dilithium2", success))
        
        # Dilithium3 (Level 3)
        success = demonstrate_dilithium_algorithm(3, "Dilithium3")
        results.append(("Dilithium3", success))
        
        # Dilithium5 (Level 5)
        success = demonstrate_dilithium_algorithm(5, "Dilithium5")
        results.append(("Dilithium5", success))
        
    except Exception as e:
        print(f"\n❌ Error during demonstration: {e}")
        return False
    
    # Educational content
    demonstrate_signature_properties()
    demonstrate_use_cases()
    demonstrate_mathematical_foundation()
    
    # Final summary
    print_separator("Demo Summary")
    
    print("\n📊 Results Summary:")
    all_success = True
    for algorithm, success in results:
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"   {algorithm}: {status}")
        all_success = all_success and success
    
    if all_success:
        print(f"\n🎉 All Dilithium demonstrations completed successfully!")
        print(f"   Dilithium provides quantum-resistant digital signatures")
        print(f"   Ready for integration into post-quantum systems")
    else:
        print(f"\n⚠️  Some demonstrations failed. Check implementation.")
    
    print(f"\n🔬 Next Steps:")
    print(f"   • Explore Kyber key encapsulation (demo_kyber.py)")
    print(f"   • Test performance with benchmarks (benchmarks.py)")
    print(f"   • Study the theoretical foundations in docs/")
    print(f"   • Integrate with real applications and protocols")
    
    print(f"\n📚 Educational Note:")
    print(f"   This implementation prioritizes understanding over optimization.")
    print(f"   For production use, consider hardened libraries like liboqs.")
    
    return all_success


if __name__ == "__main__":
    print("Starting Dilithium demonstration...")
    success = run_comprehensive_demo()
    
    if success:
        print("\n✨ Demo completed successfully! Digital signatures are quantum-safe!")
        sys.exit(0)
    else:
        print("\n❌ Demo encountered errors.")
        sys.exit(1)