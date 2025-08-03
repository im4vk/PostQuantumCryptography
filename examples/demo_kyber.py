#!/usr/bin/env python3
"""
Kyber Key Encapsulation Mechanism (KEM) Demonstration

This demo showcases the Kyber post-quantum key encapsulation mechanism,
demonstrating key generation, encapsulation, and decapsulation.

Kyber is one of the NIST-standardized post-quantum cryptographic algorithms
designed to resist attacks from both classical and quantum computers.
"""

import sys
import os
import time
import binascii

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from lattice.kyber import Kyber512, Kyber768, Kyber1024, kyber_keygen, kyber_encaps, kyber_decaps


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


def demonstrate_kyber_algorithm(security_level: int, algorithm_name: str):
    """Demonstrate Kyber KEM for a specific security level."""
    print_separator(f"Kyber {algorithm_name} - Security Level {security_level}")
    
    print(f"\n🔒 {algorithm_name} provides quantum-resistant key encapsulation")
    print(f"   Security Level: {security_level} (equivalent to AES-{128 + (security_level-1)*64})")
    print(f"   Based on: Module Learning With Errors (M-LWE) problem")
    
    # Initialize the algorithm
    if security_level == 1:
        kyber = Kyber512()
    elif security_level == 3:
        kyber = Kyber768()
    elif security_level == 5:
        kyber = Kyber1024()
    
    print(f"\n📋 Algorithm Parameters:")
    print(f"   Module dimension (k): {kyber.k}")
    print(f"   Polynomial degree (n): {kyber.n}")
    print(f"   Modulus (q): {kyber.q}")
    print(f"   Noise parameter η₁: {kyber.eta1}")
    print(f"   Noise parameter η₂: {kyber.eta2}")
    
    # Step 1: Key Generation
    print(f"\n🔑 Step 1: Key Generation")
    start_time = time.time()
    
    public_key, secret_key = kyber.keygen()
    
    keygen_time = time.time() - start_time
    print(f"   ✓ Key pair generated in {keygen_time:.4f} seconds")
    print(f"   Public key size: {len(public_key)} bytes")
    print(f"   Secret key size: {len(secret_key)} bytes")
    
    print_hex_data(public_key, "   Public Key", 16)
    print_hex_data(secret_key, "   Secret Key", 16)
    
    # Step 2: Encapsulation (Alice sends to Bob)
    print(f"\n📦 Step 2: Encapsulation")
    print(f"   Alice encapsulates a shared secret for Bob...")
    
    start_time = time.time()
    ciphertext, shared_secret_alice = kyber.encaps(public_key)
    encaps_time = time.time() - start_time
    
    print(f"   ✓ Encapsulation completed in {encaps_time:.4f} seconds")
    print(f"   Ciphertext size: {len(ciphertext)} bytes")
    print(f"   Shared secret size: {len(shared_secret_alice)} bytes")
    
    print_hex_data(ciphertext, "   Ciphertext", 16)
    print_hex_data(shared_secret_alice, "   Alice's Shared Secret")
    
    # Step 3: Decapsulation (Bob receives from Alice)
    print(f"\n🔓 Step 3: Decapsulation")
    print(f"   Bob decapsulates Alice's ciphertext...")
    
    start_time = time.time()
    shared_secret_bob = kyber.decaps(ciphertext, secret_key)
    decaps_time = time.time() - start_time
    
    print(f"   ✓ Decapsulation completed in {decaps_time:.4f} seconds")
    print_hex_data(shared_secret_bob, "   Bob's Shared Secret")
    
    # Step 4: Verification
    print(f"\n✅ Step 4: Verification")
    secrets_match = shared_secret_alice == shared_secret_bob
    
    if secrets_match:
        print(f"   🎉 SUCCESS! Shared secrets match perfectly")
        print(f"   Alice and Bob now have a 256-bit shared secret")
        print(f"   This secret can be used for symmetric encryption (AES, ChaCha20, etc.)")
    else:
        print(f"   ❌ ERROR! Shared secrets don't match")
    
    # Performance Summary
    print(f"\n⚡ Performance Summary:")
    total_time = keygen_time + encaps_time + decaps_time
    print(f"   Key Generation: {keygen_time:.4f}s")
    print(f"   Encapsulation:  {encaps_time:.4f}s")
    print(f"   Decapsulation:  {decaps_time:.4f}s")
    print(f"   Total Time:     {total_time:.4f}s")
    
    return secrets_match


def demonstrate_security_comparison():
    """Compare different Kyber security levels."""
    print_separator("Security Level Comparison")
    
    print("\n🛡️  Kyber Security Levels vs Classical Cryptography:")
    print("   ┌─────────────┬─────────────┬──────────────────┬─────────────────┐")
    print("   │ Algorithm   │ Security    │ Classical Equiv. │ Quantum Threat  │")
    print("   │             │ Level       │                  │ Resistance      │")
    print("   ├─────────────┼─────────────┼──────────────────┼─────────────────┤")
    print("   │ Kyber-512   │ Level 1     │ AES-128          │ 2⁶⁴ quantum     │")
    print("   │ Kyber-768   │ Level 3     │ AES-192          │ 2⁹⁶ quantum     │")
    print("   │ Kyber-1024  │ Level 5     │ AES-256          │ 2¹²⁸ quantum    │")
    print("   └─────────────┴─────────────┴──────────────────┴─────────────────┘")
    
    print("\n🔬 Mathematical Foundation:")
    print("   • Based on Module Learning With Errors (M-LWE)")
    print("   • Hardness assumption: finding short vectors in lattices")
    print("   • Quantum algorithms (Shor's) don't efficiently solve lattice problems")
    print("   • Best known quantum attacks still require exponential time")


def demonstrate_practical_usage():
    """Show practical usage patterns."""
    print_separator("Practical Usage Examples")
    
    print("\n💡 Example 1: Secure Communication Setup")
    print("   # Generate long-term key pair")
    print("   public_key, secret_key = kyber_keygen(security_level=3)")
    print("   ")
    print("   # Alice wants to send encrypted data to Bob")
    print("   ciphertext, shared_secret = kyber_encaps(bob_public_key)")
    print("   encrypted_data = aes_encrypt(data, shared_secret)")
    print("   ")
    print("   # Bob receives and decrypts")
    print("   shared_secret = kyber_decaps(ciphertext, bob_secret_key)")
    print("   data = aes_decrypt(encrypted_data, shared_secret)")
    
    print("\n💡 Example 2: Hybrid Cryptosystem")
    print("   # Use Kyber for key exchange, AES for bulk encryption")
    print("   pk, sk = kyber_keygen()  # Post-quantum key exchange")
    print("   ct, aes_key = kyber_encaps(pk)  # Establish AES key")
    print("   encrypted_file = aes_encrypt(large_file, aes_key)")
    
    print("\n💡 Example 3: TLS Integration")
    print("   # Post-quantum TLS handshake")
    print("   1. Client receives server's Kyber public key")
    print("   2. Client encapsulates random secret → ciphertext")
    print("   3. Server decapsulates ciphertext → same secret")
    print("   4. Both derive session keys from shared secret")


def run_comprehensive_demo():
    """Run the complete Kyber demonstration."""
    print("🚀 KYBER POST-QUANTUM KEY ENCAPSULATION MECHANISM DEMO")
    print("=" * 65)
    print("Welcome to the comprehensive Kyber (ML-KEM) demonstration!")
    print("This demo showcases NIST-standardized post-quantum cryptography.")
    
    # Test all security levels
    results = []
    
    try:
        # Kyber-512 (Level 1)
        success = demonstrate_kyber_algorithm(1, "Kyber-512")
        results.append(("Kyber-512", success))
        
        # Kyber-768 (Level 3)  
        success = demonstrate_kyber_algorithm(3, "Kyber-768")
        results.append(("Kyber-768", success))
        
        # Kyber-1024 (Level 5)
        success = demonstrate_kyber_algorithm(5, "Kyber-1024")
        results.append(("Kyber-1024", success))
        
    except Exception as e:
        print(f"\n❌ Error during demonstration: {e}")
        return False
    
    # Security comparison
    demonstrate_security_comparison()
    
    # Practical usage
    demonstrate_practical_usage()
    
    # Final summary
    print_separator("Demo Summary")
    
    print("\n📊 Results Summary:")
    all_success = True
    for algorithm, success in results:
        status = "✅ PASS" if success else "❌ FAIL"
        print(f"   {algorithm}: {status}")
        all_success = all_success and success
    
    if all_success:
        print(f"\n🎉 All Kyber demonstrations completed successfully!")
        print(f"   Kyber provides quantum-resistant key encapsulation")
        print(f"   Ready for integration into quantum-safe systems")
    else:
        print(f"\n⚠️  Some demonstrations failed. Check implementation.")
    
    print(f"\n🔬 Next Steps:")
    print(f"   • Explore Dilithium signatures (demo_dilithium.py)")
    print(f"   • Check performance benchmarks (benchmarks.py)")
    print(f"   • Study the mathematical foundations in docs/")
    print(f"   • Integrate with real cryptographic protocols")
    
    print(f"\n📚 Educational Note:")
    print(f"   This implementation prioritizes clarity over performance.")
    print(f"   For production use, consider optimized libraries like liboqs.")
    
    return all_success


if __name__ == "__main__":
    print("Starting Kyber demonstration...")
    success = run_comprehensive_demo()
    
    if success:
        print("\n✨ Demo completed successfully! Welcome to post-quantum cryptography!")
        sys.exit(0)
    else:
        print("\n❌ Demo encountered errors.")
        sys.exit(1)