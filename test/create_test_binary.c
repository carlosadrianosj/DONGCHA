/*
 * Enhanced Test Binary with Multiple Obfuscation Techniques
 * 
 * This binary contains explicit obfuscation patterns that should
 * trigger DONGCHA detection for multiple techniques.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ============================================
// 1. OPAQUE PREDICATES - Many .bss comparisons
// ============================================
// Uninitialized static variables go to .bss
static int bss_var1;  // Goes to .bss, initialized to 0 at runtime
static int bss_var2;
static int bss_var3;
static int bss_var4;
static int bss_var5;
static int bss_var6;

int opaque_predicate_test(int x) {
    int result = 0;
    
    // Multiple opaque predicates (always true - .bss vars are 0 at runtime)
    // These comparisons will always be true/false but static analysis can't tell
    if (bss_var1 >= 0) result += x;  // Always true (bss_var1 is 0)
    if (bss_var2 >= 0) result += x;  // Always true
    if (bss_var3 >= 0) result += x;  // Always true
    if (bss_var4 >= 0) result += x;  // Always true
    if (bss_var5 >= 0) result += x;  // Always true
    if (bss_var6 >= 0) result += x;  // Always true
    
    // More comparisons to reach threshold (5+)
    if (bss_var1 == 0) result++;  // Always true
    if (bss_var2 == 0) result++;  // Always true
    if (bss_var3 == 0) result++;  // Always true
    if (bss_var4 != 1) result++;  // Always true
    if (bss_var5 < 1) result++;   // Always true
    
    return result;
}

// ============================================
// 2. MBA EXPRESSIONS - High bitwise density
// ============================================
int mba_heavy_function(int x, int y) {
    // Force many bitwise operations to reach 30%+ density
    // Need 50+ instructions with 30%+ bitwise = 15+ bitwise ops
    
    int a = (x ^ y) + 2 * (x & y);           // MBA: x + y
    int b = (x | y) - (x & y);                // MBA: x ^ y
    int c = (x & ~y) | (~x & y);              // MBA: x ^ y
    int d = ((x ^ y) << 1) | ((x & y) >> 1); // Complex MBA
    int e = (x & y) ^ (x | y);               // MBA
    int f = ~(x ^ y) & (x | y);              // MBA
    int g = (x << 2) ^ (y >> 2);             // MBA with shifts
    int h = (x & 0xFF) | (y & 0xFF00);        // MBA
    int i = (x ^ 0xFFFF) & (y ^ 0xFFFF);      // MBA
    int j = ((x & y) << 1) ^ ((x | y) >> 1); // MBA
    int k = (x & ~y) | (~x & y);              // MBA
    int l = (x ^ y) + (x & y);                // MBA
    int m = (x | y) - (x & y);                // MBA
    int n = ((x ^ y) << 2) | ((x & y) >> 2); // MBA
    int o = (x & y) ^ (x | y);                // MBA
    
    // Add some arithmetic to pad instruction count
    a = a + 1;
    b = b + 2;
    c = c + 3;
    d = d + 4;
    e = e + 5;
    f = f + 6;
    g = g + 7;
    h = h + 8;
    i = i + 9;
    j = j + 10;
    k = k + 11;
    l = l + 12;
    m = m + 13;
    n = n + 14;
    o = o + 15;
    
    return a + b + c + d + e + f + g + h + i + j + k + l + m + n + o;
}

// ============================================
// 3. CONTROL FLOW FLATTENING - Dispatcher pattern
// ============================================
int cff_flattened_function(int input) {
    int state = 0;
    int result = input;
    
    // Create many blocks that all jump to dispatcher
    // Need 20+ blocks with dispatcher having 10+ predecessors
    
    while (state < 25) {  // 25 states = 25+ blocks
        switch (state) {
            case 0: result += 1; state = 1; break;
            case 1: result += 2; state = 2; break;
            case 2: result += 3; state = 3; break;
            case 3: result += 4; state = 4; break;
            case 4: result += 5; state = 5; break;
            case 5: result += 6; state = 6; break;
            case 6: result += 7; state = 7; break;
            case 7: result += 8; state = 8; break;
            case 8: result += 9; state = 9; break;
            case 9: result += 10; state = 10; break;
            case 10: result += 11; state = 11; break;
            case 11: result += 12; state = 12; break;
            case 12: result += 13; state = 13; break;
            case 13: result += 14; state = 14; break;
            case 14: result += 15; state = 15; break;
            case 15: result += 16; state = 16; break;
            case 16: result += 17; state = 17; break;
            case 17: result += 18; state = 18; break;
            case 18: result += 19; state = 19; break;
            case 19: result += 20; state = 20; break;
            case 20: result += 21; state = 21; break;
            case 21: result += 22; state = 22; break;
            case 22: result += 23; state = 23; break;
            case 23: result += 24; state = 24; break;
            case 24: result += 25; state = 25; break;  // Exit
            default: state = 25; break;
        }
    }
    
    return result;
}

// ============================================
// 4. STRING ENCRYPTION - XOR loop pattern
// ============================================
void decrypt_string_heavy(char* str, int len, int key) {
    // Multiple XOR operations in loop
    for (int i = 0; i < len; i++) {
        str[i] ^= key;
        str[i] ^= (key << 1);
        str[i] ^= (key >> 1);
        str[i] ^= 0xAA;
        str[i] ^= 0x55;
    }
    
    // Second loop for more XOR ops
    for (int i = 0; i < len; i++) {
        str[i] ^= key;
    }
}

// ============================================
// 5. DEAD CODE - Unreachable blocks
// ============================================
int dead_code_function(int x) {
    if (x > 1000) {  // This condition is never true in our test
        // Dead code block 1
        int unused1 = x * 2;
        unused1 = unused1 + 10;
        unused1 = unused1 * 3;
        
        // Dead code block 2
        int unused2 = x / 2;
        unused2 = unused2 - 5;
        unused2 = unused2 / 3;
        
        // Dead code block 3
        int unused3 = x << 2;
        unused3 = unused3 >> 1;
        
        // Dead code block 4
        int unused4 = x & 0xFF;
        unused4 = unused4 | 0xAA;
        
        // Dead code block 5
        int unused5 = x ^ 0xFF;
        unused5 = unused5 & 0xAA;
        
        return unused1 + unused2 + unused3 + unused4 + unused5;
    }
    
    return x + 1;  // Only this path is taken
}

// ============================================
// 6. ANTI-DEBUG - ptrace pattern
// ============================================
#ifdef __linux__
#include <sys/ptrace.h>
int anti_debug_check() {
    // Simulate ptrace anti-debug check
    if (ptrace(PTRACE_TRACEME, 0, 1, 0) == -1) {
        return 1;  // Debugger detected
    }
    return 0;
}
#else
int anti_debug_check() {
    return 0;
}
#endif

// ============================================
// MAIN - Test all patterns
// ============================================
int main(int argc, char* argv[]) {
    printf("DONGCHA Enhanced Test Binary\n");
    printf("============================\n");
    
    // Test 1: Opaque Predicates
    printf("\n[1] Testing Opaque Predicates...\n");
    int opaque_result = opaque_predicate_test(10);
    printf("Result: %d\n", opaque_result);
    
    // Test 2: MBA
    printf("\n[2] Testing MBA Expressions...\n");
    int mba_result = mba_heavy_function(5, 10);
    printf("Result: %d\n", mba_result);
    
    // Test 3: CFF
    printf("\n[3] Testing Control Flow Flattening...\n");
    int cff_result = cff_flattened_function(0);
    printf("Result: %d\n", cff_result);
    
    // Test 4: String Encryption
    printf("\n[4] Testing String Encryption...\n");
    char encrypted[] = {0x48, 0x45, 0x4c, 0x4c, 0x4f, 0x00};
    decrypt_string_heavy(encrypted, 5, 0x42);
    printf("Decrypted: %s\n", encrypted);
    
    // Test 5: Dead Code
    printf("\n[5] Testing Dead Code...\n");
    int dead_result = dead_code_function(10);  // Will never trigger dead code
    printf("Result: %d\n", dead_result);
    
    // Test 6: Anti-Debug
    printf("\n[6] Testing Anti-Debug...\n");
    int debug_result = anti_debug_check();
    printf("Debugger detected: %s\n", debug_result ? "Yes" : "No");
    
    printf("\nAll tests completed!\n");
    return 0;
}
