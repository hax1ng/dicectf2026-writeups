/*
 * JIT solver v11: Parallel workers with shared BSS + pipelined fork.
 *
 * Architecture:
 * - Parent: ptrace child, dump memory per layer, coordinate workers
 * - N worker processes: each searches 65536/N candidates per layer
 * - Each worker uses fork-per-candidate with MAP_SHARED BSS + child remap
 * - Workers keep max_inflight JIT children running via waitpid pipelining
 * - First worker to find answer signals via shared memory
 *
 * BSS is stored in a /dev/shm file. Parent writes to it via MAP_SHARED.
 * Workers fork JIT children that remap BSS as MAP_PRIVATE from the file.
 * This gives ~3000 fork/s per worker × N workers.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <time.h>
#include <setjmp.h>

#define READ_PLT 0x4002f0
#define PUTC_PLT 0x400300
#define MAX_KEY_SIZE 1024
#define TEXT_START 0x400000UL
#define TEXT_SIZE  0x0e0000UL
#define BSS_START  0x4e1000UL
#define BSS_END    0x8000000UL
#define BSS_SIZE   (BSS_END - BSS_START)
#define BUF_ADDR   0x90000000UL
#define BUF_SIZE   0x01000000UL

#define MAX_WORKERS 64
#define WORKER_INFLIGHT 4

struct shared_state {
    volatile int found;
    volatile int result_cand;
    volatile int layer_ready;  /* parent sets layer number when ready */
    volatile int workers_done; /* count of workers done for current layer */
    /* Layer params */
    unsigned long entry_point;
    unsigned long tail_addr;
    unsigned long next_start;
    unsigned long next_size;
    uint64_t buf_ptr;
    uint8_t sha_state[32];
    int is_last;
    int num_layers;
};

static struct shared_state *shared;

static sigjmp_buf jmp_crash;
static volatile sig_atomic_t in_jit = 0;
static void crash_handler(int sig, siginfo_t *si, void *ctx) {
    if (in_jit) siglongjmp(jmp_crash, sig);
    _exit(128 + sig);
}

static long bp_orig_word;
static void set_bp(pid_t pid) {
    bp_orig_word = ptrace(PTRACE_PEEKTEXT, pid, (void*)(unsigned long)READ_PLT, NULL);
    long patched = (bp_orig_word & ~0xFFUL) | 0xCC;
    ptrace(PTRACE_POKETEXT, pid, (void*)(unsigned long)READ_PLT, (void*)patched);
}

static void skip_read(pid_t pid, uint8_t byte) {
    struct user_regs_struct r;
    ptrace(PTRACE_GETREGS, pid, NULL, &r);
    unsigned long buf = r.rsi;
    unsigned long ret = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void*)r.rsp, NULL);
    long w = ptrace(PTRACE_PEEKDATA, pid, (void*)(buf & ~7UL), NULL);
    ((uint8_t*)&w)[buf & 7] = byte;
    ptrace(PTRACE_POKEDATA, pid, (void*)(buf & ~7UL), (void*)w);
    r.rax = 1; r.rip = ret; r.rsp += 8;
    ptrace(PTRACE_SETREGS, pid, NULL, &r);
}

static void read_child_mem(pid_t pid, unsigned long addr, void *buf, size_t len) {
    char path[64]; snprintf(path, sizeof(path), "/proc/%d/mem", pid);
    int fd = open(path, O_RDONLY); if (fd < 0) return;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off; if (chunk > 0x100000) chunk = 0x100000;
        ssize_t r = pread(fd, (char*)buf + off, chunk, addr + off);
        if (r <= 0) { memset((char*)buf + off, 0, chunk); off += chunk; } else off += r;
    }
    close(fd);
}

static int check_code(unsigned long code_addr, size_t len) {
    const uint8_t *code = (const uint8_t *)code_addr;
    int calls = 0;
    for (size_t i = 0; i + 5 <= len; i++) {
        if (code[i] == 0xe8) {
            int32_t rel = *(int32_t*)(code + i + 1);
            if (code_addr + i + 5 + rel == READ_PLT) { calls++; if (calls >= 2) return 1; }
        }
    }
    return 0;
}

/* Check if decrypted epilogue contains call to putc@plt */
static int check_putc(unsigned long code_addr, size_t len) {
    const uint8_t *code = (const uint8_t *)code_addr;
    for (size_t i = 0; i + 5 <= len; i++) {
        if (code[i] == 0xe8) {
            int32_t rel = *(int32_t*)(code + i + 1);
            if (code_addr + i + 5 + rel == PUTC_PLT) return 1;
        }
    }
    return 0;
}

static unsigned long find_jmp(unsigned long code_addr, size_t len, unsigned long target) {
    const uint8_t *code = (const uint8_t *)code_addr;
    unsigned long result = 0;
    for (size_t i = 0; i + 5 <= len; i++) {
        if (code[i] == 0xe9 || code[i] == 0xe8) {
            int32_t rel = *(int32_t*)(code + i + 1);
            if (code_addr + i + 5 + rel == target) result = code_addr + i;
        }
    }
    return result;
}

static unsigned long find_pre_reads(unsigned long code_addr, size_t len) {
    const uint8_t *code = (const uint8_t *)code_addr;
    for (size_t i = 0; i + 10 <= len; i++) {
        if (code[i] == 0x48 && code[i+1] == 0x3d &&
            code[i+2] == 0xf0 && code[i+3] == 0xff &&
            code[i+4] == 0x00 && code[i+5] == 0x00 && code[i+6] == 0x72)
            return code_addr + i + 8;
    }
    return 0;
}

static int cont_wait(pid_t pid) {
    int st;
    ptrace(PTRACE_CONT, pid, NULL, NULL); waitpid(pid, &st, 0);
    while (WIFSTOPPED(st) && WSTOPSIG(st) != SIGTRAP &&
           WSTOPSIG(st) != SIGSEGV && WSTOPSIG(st) != SIGILL) {
        ptrace(PTRACE_CONT, pid, NULL, NULL); waitpid(pid, &st, 0);
    }
    return st;
}

uint64_t saved_rsp_global;
uint64_t jit_entry;
uint8_t jit_sha[32] __attribute__((aligned(16)));
uint8_t jit_read_bytes[2];
int jit_read_count;
volatile int putc_called;

void __attribute__((naked)) fake_putc(void) {
    __asm__ volatile(
        "movl $42, %edi\n"
        "movl $231, %eax\n"  /* __NR_exit_group */
        "syscall\n"
    );
}
void __attribute__((naked)) fake_read(void) {
    __asm__ volatile(
        "movl jit_read_count(%rip), %eax\n"
        "leaq jit_read_bytes(%rip), %rcx\n"
        "movslq %eax, %rdx\n"
        "movb (%rcx, %rdx, 1), %cl\n"
        "movb %cl, (%rsi)\n"
        "incl %eax\n"
        "movl %eax, jit_read_count(%rip)\n"
        "movl $1, %eax\n"
        "ret\n"
    );
}

static int run_candidate(uint8_t b0, uint8_t b1,
    unsigned long entry_point, unsigned long tail_addr,
    unsigned long next_start, unsigned long next_size,
    uint8_t *sha_state, int is_last_layer) {
    /* Patch tail: if it's a call (e8), nop it out; if jmp (e9), replace with ret */
    if (tail_addr) {
        uint8_t *tp=(uint8_t*)tail_addr;
        if (tp[0] == 0xe8) {
            /* 5-byte NOP: 0f 1f 44 00 00 */
            tp[0]=0x0f; tp[1]=0x1f; tp[2]=0x44; tp[3]=0x00; tp[4]=0x00;
        } else {
            tp[0]=0xc3; tp[1]=tp[2]=tp[3]=tp[4]=0x90;
        }
    }
    { uint8_t *rp=(uint8_t*)READ_PLT; int32_t rel=(int32_t)((unsigned long)fake_read-(READ_PLT+5)); rp[0]=0xe9; memcpy(rp+1,&rel,4); }
    putc_called = 0;
    { uint8_t *pp=(uint8_t*)PUTC_PLT; int32_t rel=(int32_t)((unsigned long)fake_putc-(PUTC_PLT+5)); pp[0]=0xe9; memcpy(pp+1,&rel,4); }
    jit_read_bytes[0] = b0; jit_read_bytes[1] = b1; jit_read_count = 0;

    int crashed = sigsetjmp(jmp_crash, 1);
    if (crashed) return 0;
    in_jit = 1;
    jit_entry = entry_point;
    memcpy(jit_sha, sha_state, 32);

    __asm__ volatile(
        "mov %%rsp, saved_rsp_global(%%rip)\n"
        "lea jit_sha(%%rip), %%rax\n" "movdqu (%%rax), %%xmm1\n" "movdqu 16(%%rax), %%xmm2\n"
        "lea 1f(%%rip), %%rax\n" "push %%rax\n" "mov $0xfff0, %%rax\n"
        "jmp *jit_entry(%%rip)\n" "1:\n" "mov saved_rsp_global(%%rip), %%rsp\n"
        ::: "rax","rbx","rcx","rdx","rsi","rdi","rbp",
            "r8","r9","r10","r11","r12","r13","r14","r15",
            "xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","memory","cc"
    );
    in_jit = 0;
    if (is_last_layer) return check_putc(next_start, next_size);
    return check_code(next_start, next_size);
}

static int bss_fd = -1;
static int text_fd = -1;

static void worker_main(int worker_id, int n_workers) {
    struct sigaction sa2 = {0};
    sa2.sa_sigaction = crash_handler; sa2.sa_flags = SA_SIGINFO;
    sigemptyset(&sa2.sa_mask);
    sigaction(SIGSEGV, &sa2, NULL); sigaction(SIGILL, &sa2, NULL);
    sigaction(SIGBUS, &sa2, NULL); sigaction(SIGFPE, &sa2, NULL);

    int current_layer = -1;

    while (1) {
        /* Wait for parent to signal new layer */
        while (shared->layer_ready <= current_layer)
            usleep(100);
        current_layer = shared->layer_ready;
        if (current_layer >= shared->num_layers) break;

        /* Read layer params */
        unsigned long entry_point = shared->entry_point;
        unsigned long tail_addr = shared->tail_addr;
        unsigned long next_start = shared->next_start;
        unsigned long next_size = shared->next_size;
        uint64_t buf_ptr = shared->buf_ptr;
        int is_last = shared->is_last;
        uint8_t sha_state[32];
        memcpy(sha_state, (void*)shared->sha_state, 32);

        /* Reload TEXT and BSS from files (parent updated them) */
        /* TEXT: remap from file */
        mmap((void*)TEXT_START, TEXT_SIZE, PROT_READ|PROT_WRITE|PROT_EXEC,
             MAP_PRIVATE|MAP_FIXED, text_fd, 0);
        /* BSS: remap as SHARED (so our fork children can remap as PRIVATE cheaply) */
        mmap((void*)BSS_START, BSS_SIZE, PROT_READ|PROT_WRITE,
             MAP_SHARED|MAP_FIXED, bss_fd, 0);
        /* BUF: read buf_ptr data from BSS file offset */
        /* The buffer at buf_ptr is stored in a separate location.
         * Actually, the buffer data needs to come from the file too.
         * For simplicity, just reload it from the shared mapping. */

        int total = 65536;
        int per_worker = (total + n_workers - 1) / n_workers;
        int cand_start = worker_id * per_worker;
        int cand_end = cand_start + per_worker;
        if (cand_end > total) cand_end = total;

        /* Pipelined fork per candidate */
        pid_t inflight[WORKER_INFLIGHT];
        int inflight_c[WORKER_INFLIGHT];
        int nf = 0;
        int next_cand = cand_start;

        while (!shared->found && (next_cand < cand_end || nf > 0)) {
            /* Launch new children */
            while (nf < WORKER_INFLIGHT && next_cand < cand_end && !shared->found) {
                int c = next_cand++;
                pid_t p = fork();
                if (p == 0) {
                    /* JIT child: remap BSS as PRIVATE */
                    mmap((void*)BSS_START, BSS_SIZE, PROT_READ|PROT_WRITE,
                         MAP_PRIVATE|MAP_FIXED, bss_fd, 0);
                    /* Install crash handler */
                    struct sigaction sa3 = {0};
                    sa3.sa_sigaction = crash_handler; sa3.sa_flags = SA_SIGINFO;
                    sigemptyset(&sa3.sa_mask);
                    sigaction(SIGSEGV, &sa3, NULL); sigaction(SIGILL, &sa3, NULL);
                    sigaction(SIGBUS, &sa3, NULL); sigaction(SIGFPE, &sa3, NULL);

                    uint8_t b0 = c & 0xFF, b1 = (c >> 8) & 0xFF;
                    int ok = run_candidate(b0, b1, entry_point, tail_addr,
                                           next_start, next_size, sha_state, is_last);
                    _exit(ok ? 42 : 0);
                }
                inflight[nf] = p;
                inflight_c[nf] = c;
                nf++;
            }

            if (nf == 0) break;

            /* Wait for any child */
            int wst;
            pid_t done = waitpid(-1, &wst, 0);
            if (done <= 0) break;

            for (int i = 0; i < nf; i++) {
                if (inflight[i] == done) {
                    if (WIFEXITED(wst) && WEXITSTATUS(wst) == 42) {
                        shared->result_cand = inflight_c[i];
                        __sync_synchronize();
                        shared->found = 1;
                        /* Kill remaining */
                        for (int k = 0; k < nf; k++) {
                            if (k != i) { kill(inflight[k], SIGKILL); waitpid(inflight[k], NULL, 0); }
                        }
                        nf = 0;
                        goto layer_done;
                    }
                    inflight[i] = inflight[nf-1];
                    inflight_c[i] = inflight_c[nf-1];
                    nf--;
                    break;
                }
            }
        }
layer_done:
        /* Kill any remaining children */
        for (int i = 0; i < nf; i++) {
            kill(inflight[i], SIGKILL);
            waitpid(inflight[i], NULL, 0);
        }
        __sync_fetch_and_add(&shared->workers_done, 1);
    }
    _exit(0);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "Usage: %s <binary> [key_size] [n_workers]\n", argv[0]); return 1; }
    const char *binary = argv[1];
    int key_size = argc > 2 ? atoi(argv[2]) : 16;
    int n_workers = argc > 3 ? atoi(argv[3]) : 4;
    int num_layers = key_size / 2;
    uint8_t key[MAX_KEY_SIZE] = {0};

    if (n_workers > MAX_WORKERS) n_workers = MAX_WORKERS;

    fprintf(stderr, "Solving %s: %d layers (%d byte key), %d workers\n",
            binary, num_layers, key_size, n_workers);

    /* Shared state */
    shared = mmap(NULL, sizeof(struct shared_state), PROT_READ|PROT_WRITE,
                  MAP_SHARED|MAP_ANONYMOUS, -1, 0);
    memset(shared, 0, sizeof(*shared));
    shared->layer_ready = -1;
    shared->num_layers = num_layers;

    /* Create BSS and TEXT backing files */
    {
        char name[64];
        snprintf(name, sizeof(name), "/onion_bss_%d", getpid());
        bss_fd = shm_open(name, O_RDWR|O_CREAT, 0600);
        shm_unlink(name);
        ftruncate(bss_fd, BSS_SIZE);

        snprintf(name, sizeof(name), "/onion_text_%d", getpid());
        text_fd = shm_open(name, O_RDWR|O_CREAT, 0600);
        shm_unlink(name);
        ftruncate(text_fd, TEXT_SIZE);
    }

    /* Ptrace setup */
    int pipes[2]; pipe(pipes);
    pid_t child = fork();
    if (child == 0) {
        close(pipes[1]); dup2(pipes[0], 0); close(pipes[0]);
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execl(binary, binary, NULL); _exit(1);
    }
    close(pipes[0]);

    int st; waitpid(child, &st, 0);
    set_bp(child);
    ptrace(PTRACE_CONT, child, NULL, NULL); waitpid(child, &st, 0);
    if (!(WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP)) { fprintf(stderr, "Can't reach read@plt\n"); return 1; }
    { struct user_regs_struct r; ptrace(PTRACE_GETREGS, child, NULL, &r); r.rip--; ptrace(PTRACE_SETREGS, child, NULL, &r); }

    struct user_regs_struct regs;
    ptrace(PTRACE_GETREGS, child, NULL, &regs);
    while (regs.rdi != 0 || regs.rdx != 1) {
        ptrace(PTRACE_POKETEXT, child, (void*)(unsigned long)READ_PLT, (void*)bp_orig_word);
        ptrace(PTRACE_SINGLESTEP, child, NULL, NULL); waitpid(child, &st, 0);
        set_bp(child);
        ptrace(PTRACE_CONT, child, NULL, NULL); waitpid(child, &st, 0);
        if (!(WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP)) { fprintf(stderr, "Died\n"); return 1; }
        ptrace(PTRACE_GETREGS, child, NULL, &regs); regs.rip--;
        ptrace(PTRACE_SETREGS, child, NULL, &regs);
        ptrace(PTRACE_GETREGS, child, NULL, &regs);
    }

    unsigned long rsp_val = regs.rsp;
    unsigned long table[512]; int n_table = 0;
    for (int start_off = 0; start_off < 400; start_off++) {
        unsigned long val = (unsigned long)ptrace(PTRACE_PEEKDATA, child, (void*)(rsp_val + start_off * 8), NULL);
        if (val < 0x400300 || val >= 0x4e0000) continue;
        int len = 0; unsigned long prev = 0;
        for (int j = start_off; j < 700; j++) {
            unsigned long v = (unsigned long)ptrace(PTRACE_PEEKDATA, child, (void*)(rsp_val + j * 8), NULL);
            if (v >= 0x400300 && v < 0x4e0000 && v > prev) { table[len++] = v; prev = v; } else break;
        }
        if (len >= num_layers) { n_table = len; break; }
    }

    fprintf(stderr, "Found %d layer addresses\n", n_table);
    for (int i = 0; i < n_table && i < 5; i++) fprintf(stderr, "  [%d] 0x%lx\n", i, table[i]);
    if (n_table < 2) { fprintf(stderr, "Not enough layers\n"); return 1; }

    /* Map TEXT as file-backed PRIVATE, BSS as file-backed SHARED, BUF as anonymous */
    mmap((void*)TEXT_START, TEXT_SIZE, PROT_READ|PROT_WRITE|PROT_EXEC,
         MAP_SHARED|MAP_FIXED, text_fd, 0);
    mmap((void*)BSS_START, BSS_SIZE, PROT_READ|PROT_WRITE,
         MAP_SHARED|MAP_FIXED, bss_fd, 0);
    mmap((void*)BUF_ADDR, BUF_SIZE, PROT_READ|PROT_WRITE,
         MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED, -1, 0);

    fprintf(stderr, "Memory mapped, spawning %d workers...\n", n_workers);

    /* Spawn persistent workers */
    pid_t worker_pids[MAX_WORKERS];
    for (int w = 0; w < n_workers; w++) {
        worker_pids[w] = fork();
        if (worker_pids[w] == 0) {
            worker_main(w, n_workers);
            _exit(0);
        }
    }

    struct timespec total_t0;
    clock_gettime(CLOCK_MONOTONIC, &total_t0);

    for (int layer = 0; layer < num_layers; layer++) {
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);

        unsigned long layer_start = table[layer];
        unsigned long next_start = (layer + 1 < n_table) ? table[layer+1] : 0;
        unsigned long layer_size = next_start ? next_start - layer_start : 0;

        fprintf(stderr, "Layer %d/%d (0x%lx): ", layer, num_layers, layer_start);

        /* Read child memory into shared files */
        read_child_mem(child, TEXT_START, (void*)TEXT_START, TEXT_SIZE);
        read_child_mem(child, BSS_START, (void*)BSS_START, BSS_SIZE);

        uint64_t buf_ptr = 0;
        read_child_mem(child, 0x4f10a0UL, &buf_ptr, 8);
        if (buf_ptr >= BUF_ADDR && buf_ptr < BUF_ADDR + BUF_SIZE)
            read_child_mem(child, buf_ptr, (void*)buf_ptr, 0x80);

        uint8_t sha_state[32];
        read_child_mem(child, 0x4f1080UL, sha_state, 32);

        unsigned long entry_point = find_pre_reads(layer_start, layer_size + 0x200);
        unsigned long tail_addr = 0;
        if (next_start)
            tail_addr = find_jmp(layer_start, layer_size + 0x200, next_start);

        unsigned long next_size = (layer + 2 < n_table) ? table[layer+2] - next_start : 0x2000;
        if (next_size > 0x10000) next_size = 0x10000;

        if (!entry_point) { fprintf(stderr, "no entry\n"); break; }
        if (!tail_addr && next_start) { fprintf(stderr, "no tail\n"); break; }

        int is_last = (layer == num_layers - 1) && (num_layers == n_table - 1);
        fprintf(stderr, "entry@0x%lx tail@0x%lx\n", entry_point, tail_addr);
        fflush(stderr);

        /* Signal workers */
        shared->found = 0;
        shared->result_cand = -1;
        shared->workers_done = 0;
        shared->entry_point = entry_point;
        shared->tail_addr = tail_addr;
        shared->next_start = next_start;
        shared->next_size = next_size;
        shared->buf_ptr = buf_ptr;
        shared->is_last = is_last;
        memcpy((void*)shared->sha_state, sha_state, 32);
        __sync_synchronize();
        shared->layer_ready = layer;

        /* Wait for all workers to finish this layer */
        while (shared->workers_done < n_workers)
            usleep(1000);

        if (!shared->found) {
            fprintf(stderr, "  FAILED!\n");
            break;
        }

        int cand = shared->result_cand;
        key[layer*2] = cand & 0xFF;
        key[layer*2+1] = (cand >> 8) & 0xFF;

        clock_gettime(CLOCK_MONOTONIC, &t1);
        double el = (t1.tv_sec-t0.tv_sec) + (t1.tv_nsec-t0.tv_nsec)/1e9;
        fprintf(stderr, "  found 0x%04x (cand %d) in %.2fs\n", cand, cand, el);

        /* Advance ptrace child */
        skip_read(child, key[layer*2]);
        st = cont_wait(child);
        if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP) {
            struct user_regs_struct r2;
            ptrace(PTRACE_GETREGS, child, NULL, &r2); r2.rip--;
            ptrace(PTRACE_SETREGS, child, NULL, &r2);
            skip_read(child, key[layer*2+1]);
            st = cont_wait(child);
            if (WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP) {
                struct user_regs_struct r3;
                ptrace(PTRACE_GETREGS, child, NULL, &r3); r3.rip--;
                ptrace(PTRACE_SETREGS, child, NULL, &r3);
            }
        }
    }

    /* Signal workers to exit */
    shared->layer_ready = num_layers;
    for (int w = 0; w < n_workers; w++)
        waitpid(worker_pids[w], NULL, 0);

    struct timespec total_t1;
    clock_gettime(CLOCK_MONOTONIC, &total_t1);
    double total_el = (total_t1.tv_sec-total_t0.tv_sec) + (total_t1.tv_nsec-total_t0.tv_nsec)/1e9;
    fprintf(stderr, "\nTotal time: %.1fs\n", total_el);

    fprintf(stderr, "Key: ");
    for (int i = 0; i < key_size; i++) fprintf(stderr, "%02x", key[i]);
    fprintf(stderr, "\n");
    fwrite(key, 1, key_size, stdout); fflush(stdout);
    FILE *f = fopen("found_key.bin", "wb");
    if (f) { fwrite(key, 1, key_size, f); fclose(f); }
    kill(child, SIGKILL); waitpid(child, NULL, 0);
    if (bss_fd >= 0) close(bss_fd);
    if (text_fd >= 0) close(text_fd);
    return 0;
}
