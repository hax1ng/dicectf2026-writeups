#!/usr/bin/env python3
"""
GDB-scripted solver for another-onion.

Uses GDB's checkpoint/restart to snapshot/restore the debuggee process.
At each layer, checkpoint before read(), try candidate, check result,
restart if wrong.

Run: gdb -batch -x solve_gdb.py ./an_onion
Or:  python3 solve_gdb.py <binary> [key_size]
"""

import sys
import os

binary = sys.argv[1] if len(sys.argv) > 1 else "./an_onion"
key_size = int(sys.argv[2]) if len(sys.argv) > 2 else 16

# Generate a GDB script
gdb_script = f"""
set pagination off
set confirm off
set verbose off

# Don't print thread/inferior messages
set print thread-events off

file {binary}

# We'll use a pipe: write candidate bytes, then check if process reaches next read or crashes
# But GDB checkpoint approach: set breakpoint at read@plt, checkpoint before providing input

# Set breakpoint at read@plt
break *0x4002f0
run < /dev/zero

# Now we're at the first read() call (from dynamic linker or program)
# We need to skip non-stdin reads
# The binary calls read(0, buf, 1) for stdin

python
import gdb
import struct
import sys
import time

key_size = {key_size}
num_layers = key_size // 2
key = bytearray(key_size)

def get_reg(name):
    return int(gdb.parse_and_eval(f"${name}"))

def is_stdin_read():
    rdi = get_reg("rdi")
    rdx = get_reg("rdx")
    return rdi == 0 and rdx == 1

# Continue past non-stdin reads to the first stdin read
read_count = 0
while True:
    if is_stdin_read():
        break
    gdb.execute("continue", to_string=True)
    read_count += 1

print(f"Reached first stdin read after {{read_count}} other reads")

# Now we're at the first read(0, ..., 1) of layer 0
for layer in range(num_layers):
    print(f"\\nLayer {{layer}}/{{num_layers}}: brute-forcing...")
    start_time = time.time()

    # Save checkpoint
    gdb.execute("checkpoint", to_string=True)

    found = False
    for candidate in range(65536):
        b0 = candidate & 0xFF
        b1 = (candidate >> 8) & 0xFF

        # We're at read(0, buf, 1) for byte 0
        # Write b0 to the buffer and return 1
        buf_addr = get_reg("rsi")

        # Set the byte in memory
        gdb.execute(f"set *(char*){buf_addr} = {b0}", to_string=True)
        # Skip the read syscall: set rax=1 (return value) and skip past the syscall
        # Actually, we're at the PLT entry for read. Let's just set a return value.
        # Better: set breakpoint after the call, manipulate there.

        # Hmm, this is getting complex. Let me use a different approach.
        # Just write to /proc/pid/fd/0 (the pipe write end)
        break

    if not found:
        print(f"Layer {{layer}} FAILED")
        break

print(f"Key: {{key.hex()}}")
end

quit
"""

# Actually, GDB checkpoint + manipulating reads is complex.
# Let me use a cleaner approach: PTRACE_PEEKUSER/POKEUSER to redirect syscalls.
# Or even better: use the LD_PRELOAD approach.

# SIMPLEST FAST APPROACH:
# LD_PRELOAD a library that intercepts read() and provides bytes from shared memory.
# The solver writes candidate bytes to shared memory, the library reads them.
# Use fork() for snapshotting.

print("Writing LD_PRELOAD-based solver...")

preload_c = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <signal.h>
#include <sys/wait.h>
#include <stdlib.h>

// Shared memory layout:
// [0]: command (0=none, 1=provide_byte, 2=checkpoint, 3=done)
// [1]: byte value to provide
// [2]: status (0=idle, 1=waiting_for_byte, 2=reached_checkpoint, 3=crashed, 4=success)
// [4-7]: layer number
// [8-9]: candidate value
// [16-527]: found key bytes

static volatile unsigned char *shm = NULL;
static int shm_fd = -1;
static int read_count = 0;
static int stdin_reads = 0;
static ssize_t (*real_read)(int, void*, size_t) = NULL;

__attribute__((constructor))
static void init(void) {
    real_read = dlsym(RTLD_NEXT, "read");

    shm_fd = shm_open("/onion_solver", O_RDWR, 0666);
    if (shm_fd < 0) {
        // No shared memory = not being controlled, pass through
        return;
    }
    shm = mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED, shm_fd, 0);
    if (shm == MAP_FAILED) {
        shm = NULL;
        return;
    }
}

ssize_t read(int fd, void *buf, size_t count) {
    if (fd != 0 || count != 1 || !shm) {
        return real_read(fd, buf, count);
    }

    // This is a stdin read(0, ..., 1) - an onion layer read
    stdin_reads++;

    // Signal that we need a byte
    shm[2] = 1; // status = waiting_for_byte

    // Wait for command
    while (shm[0] == 0) {
        usleep(1);
    }

    if (shm[0] == 1) {
        // Provide byte
        *(unsigned char*)buf = shm[1];
        shm[0] = 0; // clear command
        shm[2] = 0; // idle
        return 1;
    }

    return 0;
}
""";

# This is getting overengineered. Let me go back to basics.
# The simplest approach that can handle 256 layers in 30 minutes:
#
# Each layer takes ~0.1s to execute (SHA256 rounds).
# For each layer, we try up to 65536 candidates.
# If each trial takes 0.1s (one layer execution), worst case:
#   256 * 65536 * 0.1s = 1,677,721s = too slow
#
# Average case (found at half): still 800K seconds.
#
# We MUST use process snapshotting (fork/COW) to avoid re-executing
# all previous layers for each candidate.
#
# With snapshotting, each trial only runs ONE layer (~0.1s).
# 256 * 65536 * 0.1s = still too slow.
#
# Even with snapshotting, 65536 * 0.1s = 6553s per layer = ~109 min.
# That's for ONE layer. With 256 layers = years.
#
# The initial SHA256 rounds (Phase 1) loop 0xfff0/0x40 ≈ 1000 iterations.
# But the main computation per candidate is in Phase 3: 0x80 iterations
# with 52 SHA256 rounds each = 6656 sha256rnds2 operations.
# Plus Phase 5: another 0x80 * ~90 sha256rnds2 = 11520.
# Total ~18000 sha256rnds2 per candidate.
# sha256rnds2 takes ~3 cycles. So ~54000 cycles per candidate.
# At 3GHz = ~18 microseconds per candidate.
# 65536 * 18us = 1.18 seconds per layer.
# 256 * 1.18s = ~302 seconds = 5 minutes. FEASIBLE!
#
# But only if we run the computation NATIVELY (not through ptrace/GDB overhead).
# The ptrace overhead per syscall is ~100us, which would kill performance.
#
# So the RIGHT approach: write a C program that:
# 1. Loads the binary into memory
# 2. Executes each layer natively with SHA-NI support
# 3. For the XOR chain parts, reads from the BSS memory
# 4. Brute-forces by calling the layer function directly with different inputs
#
# But the layer code has embedded addresses and is self-modifying.
# We need to execute the actual machine code.
#
# CLEAN APPROACH: JIT-execute the layer code.
# 1. Load binary into RWX memory
# 2. Set up BSS
# 3. For each layer:
#    a. Save state (memcpy of BSS + SHA state)
#    b. For each candidate:
#       - Restore state
#       - Execute layer (call the function)
#       - Check if next layer is properly decrypted
#    c. Proceed with correct candidate

print("The computation is fast enough to brute-force in native C code.")
print("Writing JIT-based solver...")

with open("solve_jit.c", "w") as f:
    f.write("""// JIT-execute solver: load binary, run layers natively
// gcc -O2 -o solve_jit solve_jit.c -lm
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <signal.h>
#include <setjmp.h>
#include <time.h>

// We load the binary's segments into memory at their original addresses.
// Then we set up the read() function to be intercepted.
// We call each layer function directly, with our candidate input.

// The binary uses read(0, buf, 1) to get input bytes.
// We intercept this by hooking the PLT/GOT entry for read.

static uint8_t *input_bytes;
static int input_idx;
static int input_count;

// Custom read function
ssize_t my_read(int fd, void *buf, size_t count) {
    if (fd == 0 && count == 1 && input_idx < input_count) {
        *(uint8_t*)buf = input_bytes[input_idx++];
        return 1;
    }
    return 0;
}

// Custom write function (for final output)
static char output_buf[4096];
static int output_len;

ssize_t my_write(int fd, const void *buf, size_t count) {
    if (fd == 1) {
        memcpy(output_buf + output_len, buf, count);
        output_len += count;
    }
    return count;
}

// Signal handler for crashes
static sigjmp_buf jmp_buf_crash;
static volatile int in_trial = 0;

void crash_handler(int sig) {
    if (in_trial) {
        siglongjmp(jmp_buf_crash, 1);
    }
    _exit(128 + sig);
}

// Parse ELF and load segments
struct segment {
    uint64_t vaddr;
    uint64_t offset;
    uint64_t filesz;
    uint64_t memsz;
    uint32_t flags;
};

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <binary> [key_size]\\n", argv[0]);
        return 1;
    }

    const char *path = argv[1];
    int key_size = argc > 2 ? atoi(argv[2]) : 16;
    int num_layers = key_size / 2;

    // Read binary
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); return 1; }
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *binary = malloc(fsize);
    fread(binary, 1, fsize, f);
    fclose(f);

    // Parse ELF headers
    uint64_t e_phoff = *(uint64_t*)(binary + 0x20);
    uint16_t e_phentsize = *(uint16_t*)(binary + 0x36);
    uint16_t e_phnum = *(uint16_t*)(binary + 0x38);

    // Map segments
    for (int i = 0; i < e_phnum; i++) {
        uint8_t *ph = binary + e_phoff + i * e_phentsize;
        uint32_t p_type = *(uint32_t*)(ph);
        if (p_type != 1) continue; // PT_LOAD

        uint64_t p_offset = *(uint64_t*)(ph + 0x08);
        uint64_t p_vaddr = *(uint64_t*)(ph + 0x10);
        uint64_t p_filesz = *(uint64_t*)(ph + 0x20);
        uint64_t p_memsz = *(uint64_t*)(ph + 0x28);

        uint64_t aligned_start = p_vaddr & ~0xFFFUL;
        uint64_t aligned_end = (p_vaddr + p_memsz + 0xFFF) & ~0xFFFUL;
        uint64_t map_size = aligned_end - aligned_start;

        void *mem = mmap((void*)aligned_start, map_size,
                         PROT_READ|PROT_WRITE|PROT_EXEC,
                         MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE,
                         -1, 0);
        if (mem == MAP_FAILED) {
            // Try without MAP_FIXED_NOREPLACE
            mem = mmap((void*)aligned_start, map_size,
                       PROT_READ|PROT_WRITE|PROT_EXEC,
                       MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED,
                       -1, 0);
            if (mem == MAP_FAILED) {
                perror("mmap segment");
                fprintf(stderr, "  addr=0x%lx size=0x%lx\\n", aligned_start, map_size);
                continue;
            }
        }

        // Copy file contents
        if (p_filesz > 0) {
            memcpy((void*)p_vaddr, binary + p_offset, p_filesz);
        }

        fprintf(stderr, "Mapped 0x%lx-0x%lx (file 0x%lx+0x%lx)\\n",
                aligned_start, aligned_end, p_offset, p_filesz);
    }

    free(binary);

    // Set up mmap'd region at 0x90000000 (used by the binary)
    void *mmap_region = mmap((void*)0x90000000UL, 0x1000000,
                             PROT_READ|PROT_WRITE,
                             MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED, -1, 0);
    if (mmap_region == MAP_FAILED) { perror("mmap 0x90000000"); return 1; }
    *(void**)(0x41a0a0) = mmap_region; // data_41a0a0 = pointer to buffer

    // Set up initial SHA256 state (from sub_407970)
    uint8_t sha_init[] = {
        0xe9, 0x23, 0x26, 0x1e, 0xc0, 0x81, 0x09, 0xe7,
        0xb1, 0x79, 0x8e, 0x94, 0xdb, 0x6f, 0xac, 0x11,
        0xeb, 0xb9, 0xcf, 0x92, 0xdb, 0xa2, 0x00, 0xd4,
        0x71, 0x27, 0xc8, 0x64, 0xc9, 0x0e, 0xc2, 0x43
    };
    memcpy((void*)0x41a080, sha_init, 32);

    // Hook read/write: patch GOT entries
    // read@got is at some address. Let's find it.
    // From the binary: read@plt is at 0x4002f0
    // PLT stub: jmp *read@got
    // GOT entry for read: need to check
    // Actually, let's just overwrite the GOT entry.
    // read@plt at 0x4002f0: ff 25 XX XX XX XX (jmp [rip+offset])
    uint8_t *plt_read = (uint8_t*)0x4002f0;
    // The instruction is: jmp qword [rip + offset]
    // ff 25 = jmp [rip+disp32]
    if (plt_read[0] == 0xff && plt_read[1] == 0x25) {
        int32_t disp = *(int32_t*)(plt_read + 2);
        uint64_t got_addr = 0x4002f6 + disp; // rip after instruction + displacement
        fprintf(stderr, "read@GOT at 0x%lx\\n", got_addr);
        *(uint64_t*)got_addr = (uint64_t)my_read;
    }

    // Similarly for write
    // Need to find write@plt - check if it exists
    // From binary: mprotect, read, __libc_start_main, write are imported
    // write@plt should be nearby
    uint8_t *plt_base = (uint8_t*)0x4002d0;
    // PLT entries are 16 bytes each
    // PLT[0] = resolver, PLT[1] = first import, etc.
    // Let's check each PLT entry
    for (int i = 0; i < 5; i++) {
        uint8_t *entry = plt_base + i * 0x10;
        if (entry[0] == 0xff && entry[1] == 0x25) {
            int32_t disp = *(int32_t*)(entry + 2);
            uint64_t got_addr = (uint64_t)(entry + 6) + disp;
            fprintf(stderr, "PLT[%d] at 0x%lx -> GOT 0x%lx\\n",
                    i, (uint64_t)entry, got_addr);
        }
    }

    // Get layer addresses from sub_407970
    // These are hardcoded in the binary's setup function.
    // We need to extract them. For now, let's call sub_407970 to set things up.
    // Actually, sub_407970 also calls sub_400410() which is the first layer.
    // We can't call it directly.

    // Instead, let's replicate what sub_407970 does:
    // 1. Set function table
    // 2. Call mmap (already done)
    // 3. Set SHA init state (already done)
    // 4. Call sub_400410()

    // But we need the function table. Let's extract it.
    // sub_407970 at 0x407970 copies function pointers:
    // arg1[0] = 0x400410
    // arg1[1] = 0x400f50
    // arg1[2..] from hardcoded data at 0x407989+7 = inline in the function

    // For the solver, we don't need the function table on the stack.
    // We just need to know the layer addresses.

    // Read the function table from the binary
    // Hardcoded bytes at 0x407989:
    uint64_t layer_addrs[512];
    int n_layers_found = 2;
    layer_addrs[0] = 0x400410; // sub_400410
    layer_addrs[1] = *(uint64_t*)(0x407981); // actually it's a mov instruction
    // This is getting complicated. Let me just hardcode for the example and parse for real.

    // For now: extract from the binary's setup code
    // The function stores: [arg1+0]=0x400410, [arg1+8]=0x400f50,
    // then memcpy 7*8 bytes from inline data

    // Read the inline data
    uint8_t *func_data = (uint8_t*)0x407993; // address of the memcpy source
    // Actually from the decompilation:
    // memcpy(&arg1[2], data_at_0x407993, 0x38) -- 7 entries
    // The data is embedded in the function at that address.

    // Let's just read it:
    layer_addrs[0] = 0x400410;

    // Read layer_addrs[1] from the mov instruction at 0x40797a
    // 0x40797a: mov qword [rdi], IMM
    // Actually these are mov instructions, not a data blob.
    // Let me just extract from the memcpy:
    // The memcpy source data starts at the address referenced by the LEA before memcpy
    // From disassembly: the addresses are 0x401c00, 0x402f30, 0x4035f0, 0x4047e0,
    // 0x405510, 0x4061d0, 0x4072b0

    // For a general solver, we need to parse this from the binary.
    // The setup function (sub_407970) is the same structure in all generated binaries.
    // Let me parse it from the raw bytes.

    // sub_407970: look for the mov and memcpy pattern
    // At 0x40797a: 48 c7 07 XX XX XX XX  = mov qword [rdi], imm32
    // Wait, it stores a function pointer which is 64-bit. Let me check the actual bytes.

    // Actually, from the decompilation:
    // *arg1 = sub_400410          -> mov [rdi], 0x400410 (sign-extended)
    // arg1[1] = sub_400f50        -> mov [rdi+8], 0x400f50
    // memcpy(&arg1[2], data, 0x38) -> 7 more addresses

    // The memcpy source is inline in the .text section.
    // Let me find it by looking for the pattern.

    fprintf(stderr, "\\nSetup complete. Starting brute force...\\n");

    // Install crash handler
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = crash_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGFPE, &sa, NULL);

    // For simplicity: just call sub_400410 with the right setup.
    // The function reads from stdin (via read@plt, now hooked).
    // It decrypts the next layer and jumps to it.
    // If decryption is correct, the next layer will call read again.
    // If wrong, it'll crash (caught by our handler).

    // For brute force:
    // 1. Save state (SHA state, BSS, .text)
    // 2. Set input_bytes to candidate
    // 3. Call layer function
    // 4. If it calls read again, we know the candidate was correct
    // 5. Restore state, try next candidate

    // But "calls read again" means it's in the NEXT layer.
    // We need to detect this. We can use a counter in my_read.

    // Strategy: For each layer, set input to 2 candidate bytes.
    // Call the layer function. It will:
    // - Read 2 bytes (our candidate)
    // - Compute and decrypt next layer
    // - Jump to next layer
    // - Next layer starts with SHA rounds, then calls read
    // - When my_read is called for the 3rd time, we know it worked!

    // But the jump is a tail call, so we can't easily return.
    // We need to catch the 3rd read call and longjmp out.

    // Alternative: hook read to longjmp after the 2nd read per layer.

    // This is getting complex. Let me just run the binary as a subprocess
    // with fork for COW snapshotting.

    fprintf(stderr, "JIT approach needs more work. Use fork-based solver.\\n");
    return 1;
}
""")

print("Generated solve_jit.c")
print()
print("Actually, let me use the simplest correct approach:")
print("Run the binary under ptrace, use PTRACE_CONT with breakpoint at read@plt,")
print("and save/restore via /proc/pid/mem.")
