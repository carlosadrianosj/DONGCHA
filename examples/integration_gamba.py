#!/usr/bin/env python3
"""
GAMBA++ Integration Example

Demonstrates MBA expression simplification using GAMBA++.
"""

from dongcha.integrations.gamba import GAMBAAdapter


def main():
    """GAMBA++ integration example"""
    print("[*] Initializing GAMBA++ adapter...")
    
    try:
        adapter = GAMBAAdapter()
        print(f"[+] GAMBA++ found at: {adapter.gamba_path}")
        print(f"[+] Version: {adapter.version}")
        
        # Check for updates
        if adapter.check_for_updates():
            print("[!] Updates available. Run 'dongcha update-gamba' to update.")
        else:
            print("[+] GAMBA++ is up to date")
        
        # Simplify MBA expression
        expression = "(x ^ y) + 2*(x & y)"
        print(f"\n[*] Simplifying: {expression}")
        
        simplified = adapter.simplify_mba(expression, bitcount=32)
        if simplified:
            print(f"[+] Simplified: {simplified}")
        else:
            print("[!] Simplification failed")
            
    except Exception as e:
        print(f"[!] Error: {e}")


if __name__ == '__main__':
    main()

