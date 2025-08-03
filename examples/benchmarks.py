#!/usr/bin/env python3
"""
Post-Quantum Cryptography Performance Benchmarks

This script provides comprehensive performance benchmarks for all implemented
PQC algorithms, measuring key generation, encryption/signing, and 
decryption/verification times across different security levels.
"""

import sys
import os
import time
import statistics
from typing import List, Dict, Tuple, Callable

# Add the src directory to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from lattice.kyber import Kyber512, Kyber768, Kyber1024
from lattice.dilithium import Dilithium2, Dilithium3, Dilithium5


class BenchmarkSuite:
    """Comprehensive benchmarking suite for PQC algorithms."""
    
    def __init__(self, iterations: int = 10, warmup: int = 3):
        self.iterations = iterations
        self.warmup = warmup
        self.results = {}
    
    def time_function(self, func: Callable, *args, **kwargs) -> Tuple[float, any]:
        """
        Time a function call and return both execution time and result.
        
        Performs warmup runs followed by timed iterations for accuracy.
        """
        # Warmup runs
        for _ in range(self.warmup):
            try:
                func(*args, **kwargs)
            except Exception:
                pass
        
        # Timed runs
        times = []
        result = None
        
        for _ in range(self.iterations):
            start_time = time.perf_counter()
            result = func(*args, **kwargs)
            end_time = time.perf_counter()
            times.append(end_time - start_time)
        
        avg_time = statistics.mean(times)
        return avg_time, result
    
    def benchmark_kyber(self, kyber_class, name: str) -> Dict[str, float]:
        """Benchmark a Kyber variant."""
        print(f"\n🔑 Benchmarking {name}...")
        
        kyber = kyber_class()
        results = {}
        
        # Key Generation
        print("   ⏱️  Measuring key generation...")
        keygen_time, (pk, sk) = self.time_function(kyber.keygen)
        results['keygen'] = keygen_time
        
        # Encapsulation
        print("   ⏱️  Measuring encapsulation...")
        encaps_time, (ct, ss1) = self.time_function(kyber.encaps, pk)
        results['encaps'] = encaps_time
        
        # Decapsulation
        print("   ⏱️  Measuring decapsulation...")
        decaps_time, ss2 = self.time_function(kyber.decaps, ct, sk)
        results['decaps'] = decaps_time
        
        # Verify correctness
        if ss1 != ss2:
            print("   ❌ Error: Shared secrets don't match!")
            return None
        
        results['total'] = keygen_time + encaps_time + decaps_time
        
        # Calculate sizes
        results['pk_size'] = len(pk)
        results['sk_size'] = len(sk)
        results['ct_size'] = len(ct)
        results['ss_size'] = len(ss1)
        
        return results
    
    def benchmark_dilithium(self, dilithium_class, name: str) -> Dict[str, float]:
        """Benchmark a Dilithium variant."""
        print(f"\n✍️  Benchmarking {name}...")
        
        dilithium = dilithium_class()
        results = {}
        
        # Test message
        message = b"Benchmark test message for Dilithium digital signatures!"
        
        # Key Generation
        print("   ⏱️  Measuring key generation...")
        keygen_time, (pk, sk) = self.time_function(dilithium.keygen)
        results['keygen'] = keygen_time
        
        # Signing
        print("   ⏱️  Measuring signing...")
        sign_time, signature = self.time_function(dilithium.sign, message, sk)
        results['sign'] = sign_time
        
        # Verification
        print("   ⏱️  Measuring verification...")
        verify_time, is_valid = self.time_function(dilithium.verify, message, signature, pk)
        results['verify'] = verify_time
        
        # Verify correctness
        if not is_valid:
            print("   ❌ Error: Signature verification failed!")
            return None
        
        results['total'] = keygen_time + sign_time + verify_time
        
        # Calculate sizes
        results['pk_size'] = len(pk)
        results['sk_size'] = len(sk)
        results['sig_size'] = len(signature)
        results['msg_size'] = len(message)
        
        return results
    
    def format_time(self, seconds: float) -> str:
        """Format time in appropriate units."""
        if seconds < 1e-6:
            return f"{seconds*1e9:.1f} ns"
        elif seconds < 1e-3:
            return f"{seconds*1e6:.1f} μs"
        elif seconds < 1:
            return f"{seconds*1e3:.1f} ms"
        else:
            return f"{seconds:.3f} s"
    
    def format_size(self, bytes_size: int) -> str:
        """Format size in appropriate units."""
        if bytes_size < 1024:
            return f"{bytes_size} B"
        elif bytes_size < 1024**2:
            return f"{bytes_size/1024:.1f} KB"
        else:
            return f"{bytes_size/(1024**2):.1f} MB"
    
    def print_kyber_results(self, results: Dict[str, Dict[str, float]]):
        """Print formatted Kyber benchmark results."""
        print("\n" + "="*80)
        print(" KYBER (ML-KEM) PERFORMANCE RESULTS")
        print("="*80)
        
        # Performance table
        print("\n⚡ PERFORMANCE (average over {} iterations):".format(self.iterations))
        print("┌─────────────┬─────────────┬─────────────┬─────────────┬─────────────┐")
        print("│ Algorithm   │ KeyGen      │ Encaps      │ Decaps      │ Total       │")
        print("├─────────────┼─────────────┼─────────────┼─────────────┼─────────────┤")
        
        for name, data in results.items():
            if data:
                print(f"│ {name:<11} │ {self.format_time(data['keygen']):>11} │ "
                      f"{self.format_time(data['encaps']):>11} │ {self.format_time(data['decaps']):>11} │ "
                      f"{self.format_time(data['total']):>11} │")
        
        print("└─────────────┴─────────────┴─────────────┴─────────────┴─────────────┘")
        
        # Size table
        print("\n📦 SIZES:")
        print("┌─────────────┬─────────────┬─────────────┬─────────────┬─────────────┐")
        print("│ Algorithm   │ Public Key  │ Secret Key  │ Ciphertext  │ Shared Sec  │")
        print("├─────────────┼─────────────┼─────────────┼─────────────┼─────────────┤")
        
        for name, data in results.items():
            if data:
                print(f"│ {name:<11} │ {self.format_size(data['pk_size']):>11} │ "
                      f"{self.format_size(data['sk_size']):>11} │ {self.format_size(data['ct_size']):>11} │ "
                      f"{self.format_size(data['ss_size']):>11} │")
        
        print("└─────────────┴─────────────┴─────────────┴─────────────┴─────────────┘")
    
    def print_dilithium_results(self, results: Dict[str, Dict[str, float]]):
        """Print formatted Dilithium benchmark results."""
        print("\n" + "="*80)
        print(" DILITHIUM (ML-DSA) PERFORMANCE RESULTS")
        print("="*80)
        
        # Performance table
        print("\n⚡ PERFORMANCE (average over {} iterations):".format(self.iterations))
        print("┌─────────────┬─────────────┬─────────────┬─────────────┬─────────────┐")
        print("│ Algorithm   │ KeyGen      │ Sign        │ Verify      │ Total       │")
        print("├─────────────┼─────────────┼─────────────┼─────────────┼─────────────┤")
        
        for name, data in results.items():
            if data:
                print(f"│ {name:<11} │ {self.format_time(data['keygen']):>11} │ "
                      f"{self.format_time(data['sign']):>11} │ {self.format_time(data['verify']):>11} │ "
                      f"{self.format_time(data['total']):>11} │")
        
        print("└─────────────┴─────────────┴─────────────┴─────────────┴─────────────┘")
        
        # Size table
        print("\n📦 SIZES:")
        print("┌─────────────┬─────────────┬─────────────┬─────────────┐")
        print("│ Algorithm   │ Public Key  │ Secret Key  │ Signature   │")
        print("├─────────────┼─────────────┼─────────────┼─────────────┤")
        
        for name, data in results.items():
            if data:
                print(f"│ {name:<11} │ {self.format_size(data['pk_size']):>11} │ "
                      f"{self.format_size(data['sk_size']):>11} │ {self.format_size(data['sig_size']):>11} │")
        
        print("└─────────────┴─────────────┴─────────────┴─────────────┘")
    
    def calculate_throughput(self, results: Dict[str, Dict[str, float]]):
        """Calculate and display throughput metrics."""
        print("\n" + "="*80)
        print(" THROUGHPUT ANALYSIS")
        print("="*80)
        
        print("\n🚀 OPERATIONS PER SECOND:")
        
        for name, data in results.items():
            if data and 'keygen' in data:
                keygen_ops = 1.0 / data['keygen']
                
                if 'encaps' in data:  # Kyber
                    encaps_ops = 1.0 / data['encaps']
                    decaps_ops = 1.0 / data['decaps']
                    print(f"\n   {name}:")
                    print(f"     Key Generation: {keygen_ops:,.0f} ops/sec")
                    print(f"     Encapsulation:  {encaps_ops:,.0f} ops/sec")
                    print(f"     Decapsulation:  {decaps_ops:,.0f} ops/sec")
                
                elif 'sign' in data:  # Dilithium
                    sign_ops = 1.0 / data['sign']
                    verify_ops = 1.0 / data['verify']
                    print(f"\n   {name}:")
                    print(f"     Key Generation: {keygen_ops:,.0f} ops/sec")
                    print(f"     Signing:        {sign_ops:,.0f} ops/sec")
                    print(f"     Verification:   {verify_ops:,.0f} ops/sec")
    
    def security_performance_analysis(self, kyber_results, dilithium_results):
        """Analyze security vs performance trade-offs."""
        print("\n" + "="*80)
        print(" SECURITY vs PERFORMANCE ANALYSIS")
        print("="*80)
        
        print("\n🛡️  SECURITY LEVELS:")
        security_levels = {
            'Kyber-512': 1, 'Kyber-768': 3, 'Kyber-1024': 5,
            'Dilithium2': 2, 'Dilithium3': 3, 'Dilithium5': 5
        }
        
        print("┌─────────────┬─────────────┬─────────────┬─────────────┐")
        print("│ Algorithm   │ Security    │ Performance │ Efficiency  │")
        print("│             │ Level       │ (ops/sec)   │ Ratio       │")
        print("├─────────────┼─────────────┼─────────────┼─────────────┤")
        
        # Kyber analysis
        if kyber_results:
            for name, data in kyber_results.items():
                if data:
                    level = security_levels.get(name, 0)
                    total_ops = 1.0 / data['total']
                    efficiency = total_ops / level if level > 0 else 0
                    print(f"│ {name:<11} │ {level:>11} │ {total_ops:>11.0f} │ {efficiency:>11.0f} │")
        
        # Dilithium analysis
        if dilithium_results:
            for name, data in dilithium_results.items():
                if data:
                    level = security_levels.get(name, 0)
                    total_ops = 1.0 / data['total']
                    efficiency = total_ops / level if level > 0 else 0
                    print(f"│ {name:<11} │ {level:>11} │ {total_ops:>11.0f} │ {efficiency:>11.0f} │")
        
        print("└─────────────┴─────────────┴─────────────┴─────────────┘")
        
        print("\n📊 ANALYSIS:")
        print("   • Higher security levels generally require more computation")
        print("   • Efficiency ratio = (ops/sec) / security_level")
        print("   • Best efficiency ratio indicates optimal security/performance balance")
    
    def run_comprehensive_benchmark(self):
        """Run complete benchmark suite."""
        print("🚀 POST-QUANTUM CRYPTOGRAPHY BENCHMARK SUITE")
        print("=" * 60)
        print(f"Running {self.iterations} iterations with {self.warmup} warmup runs")
        
        # Benchmark Kyber variants
        kyber_results = {}
        
        try:
            kyber_results['Kyber-512'] = self.benchmark_kyber(Kyber512, 'Kyber-512')
            kyber_results['Kyber-768'] = self.benchmark_kyber(Kyber768, 'Kyber-768')
            kyber_results['Kyber-1024'] = self.benchmark_kyber(Kyber1024, 'Kyber-1024')
        except Exception as e:
            print(f"❌ Error benchmarking Kyber: {e}")
        
        # Benchmark Dilithium variants
        dilithium_results = {}
        
        try:
            dilithium_results['Dilithium2'] = self.benchmark_dilithium(Dilithium2, 'Dilithium2')
            dilithium_results['Dilithium3'] = self.benchmark_dilithium(Dilithium3, 'Dilithium3')
            dilithium_results['Dilithium5'] = self.benchmark_dilithium(Dilithium5, 'Dilithium5')
        except Exception as e:
            print(f"❌ Error benchmarking Dilithium: {e}")
        
        # Print results
        if kyber_results:
            self.print_kyber_results(kyber_results)
        
        if dilithium_results:
            self.print_dilithium_results(dilithium_results)
        
        # Combined analysis
        all_results = {**kyber_results, **dilithium_results}
        if all_results:
            self.calculate_throughput(all_results)
            self.security_performance_analysis(kyber_results, dilithium_results)
        
        # Performance notes
        print("\n" + "="*80)
        print(" PERFORMANCE NOTES")
        print("="*80)
        
        print("\n📝 IMPLEMENTATION NOTES:")
        print("   • This is an educational implementation prioritizing clarity")
        print("   • Production implementations use optimized libraries (liboqs)")
        print("   • Performance can be improved with:")
        print("     - Assembly optimizations")
        print("     - SIMD instructions")
        print("     - Hardware acceleration")
        print("     - Constant-time implementations")
        
        print("\n⚠️  BENCHMARK LIMITATIONS:")
        print("   • Single-threaded Python implementation")
        print("   • No low-level optimizations applied")
        print("   • Times may vary significantly between systems")
        print("   • Results are for educational comparison only")
        
        print("\n🎯 REAL-WORLD EXPECTATIONS:")
        print("   • Optimized C implementations: 10-100x faster")
        print("   • Hardware acceleration: 100-1000x faster")
        print("   • Production systems: <1ms for most operations")
        
        return kyber_results, dilithium_results


def main():
    """Main benchmark execution."""
    print("Starting comprehensive PQC benchmark suite...\n")
    
    # Get number of iterations from command line or use default
    iterations = 10
    if len(sys.argv) > 1:
        try:
            iterations = int(sys.argv[1])
        except ValueError:
            print("Invalid iteration count, using default (10)")
    
    # Run benchmarks
    benchmark = BenchmarkSuite(iterations=iterations)
    kyber_results, dilithium_results = benchmark.run_comprehensive_benchmark()
    
    # Final summary
    print("\n" + "="*80)
    print(" BENCHMARK SUMMARY")
    print("="*80)
    
    total_algorithms = len([r for r in kyber_results.values() if r]) + \
                      len([r for r in dilithium_results.values() if r])
    
    print(f"\n✅ Successfully benchmarked {total_algorithms} algorithms")
    print(f"📊 Performed {iterations} iterations per operation")
    print(f"⏱️  Total benchmark time: {benchmark.iterations * total_algorithms * 3:.1f}+ seconds")
    
    print(f"\n🔍 Key Findings:")
    if kyber_results:
        fastest_kyber = min(kyber_results.keys(), 
                           key=lambda k: kyber_results[k]['total'] if kyber_results[k] else float('inf'))
        print(f"   • Fastest Kyber: {fastest_kyber}")
    
    if dilithium_results:
        fastest_dilithium = min(dilithium_results.keys(),
                               key=lambda k: dilithium_results[k]['total'] if dilithium_results[k] else float('inf'))
        print(f"   • Fastest Dilithium: {fastest_dilithium}")
    
    print(f"\n📚 Next Steps:")
    print(f"   • Compare with production implementations (liboqs)")
    print(f"   • Test on different hardware architectures")
    print(f"   • Measure memory usage and side-channel resistance")
    print(f"   • Integrate performance profiling tools")
    
    print(f"\n🎉 Benchmark completed successfully!")


if __name__ == "__main__":
    main()