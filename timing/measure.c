// Times x25519/library.elf's `ecdh` on this processor, and asks whether the time tells a fixed secret key from random ones.
// This is a test in the way of dudect (Reparaz, Balasch and Verbauwhede, 2017), not a proof.
//
//   cc -O2 -o measure timing/measure.c -lm && ./measure x25519/library.elf 500000
//
// Every call gets one of two kinds of secret, in random order. Welch's t compares the two kinds, for all calls and for those
// below each of 100 cut-offs, which take away the slow calls that something else held up. The limit for |t| is 4.5.
// Before it says anything about `ecdh`, it checks itself: a difference that is planted must be found, and two kinds
// that are drawn in the same way must not differ.
#define _GNU_SOURCE
#include <elf.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>

#define ECDH 0xb200  // where `x25519::curve25519_51::ecdh` is in this file, as in the certificate
#define LIMIT 4.5
#define CUTS 100

static uint64_t state[2];
static uint64_t next(void) {  // xorshift128+
    uint64_t a = state[0], b = state[1];
    state[0] = b;
    a ^= a << 23;
    state[1] = a ^ b ^ (a >> 17) ^ (b >> 26);
    return state[1] + b;
}

static void fail(const char *what) {
    fprintf(stderr, "%s\n", what);
    exit(2);
}

// Puts the file in memory as Linux would, and returns where it is.
static uint8_t *load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) fail("can't open the library");
    static uint8_t file[1 << 20];
    size_t size = fread(file, 1, sizeof file, f);
    fclose(f);
    Elf64_Ehdr *head = (Elf64_Ehdr *)file;
    if (size < sizeof *head || memcmp(head->e_ident, ELFMAG, SELFMAG)) fail("not an ELF file");
    Elf64_Phdr *part = (Elf64_Phdr *)(file + head->e_phoff);
    uint64_t end = 0;
    for (int i = 0; i < head->e_phnum; i++)
        if (part[i].p_type == PT_LOAD && part[i].p_vaddr + part[i].p_memsz > end) end = part[i].p_vaddr + part[i].p_memsz;
    end = (end + 4095) & ~4095ul;
    uint8_t *base = mmap(0, end, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (base == MAP_FAILED) fail("no memory for the library");
    for (int i = 0; i < head->e_phnum; i++)
        if (part[i].p_type == PT_LOAD) memcpy(base + part[i].p_vaddr, file + part[i].p_offset, part[i].p_filesz);
    for (int i = 0; i < head->e_phnum; i++) {
        if (part[i].p_type != PT_DYNAMIC) continue;
        uint64_t at = 0, bytes = 0;
        for (Elf64_Dyn *d = (Elf64_Dyn *)(base + part[i].p_vaddr); d->d_tag != DT_NULL; d++) {
            if (d->d_tag == DT_RELA) at = d->d_un.d_ptr;
            if (d->d_tag == DT_RELASZ) bytes = d->d_un.d_val;
        }
        for (Elf64_Rela *r = (Elf64_Rela *)(base + at); (uint8_t *)r < base + at + bytes; r++) {
            if (ELF64_R_TYPE(r->r_info) != R_X86_64_RELATIVE) fail("an unknown relocation");
            *(uint64_t *)(base + r->r_offset) = (uint64_t)base + r->r_addend;
        }
    }
    for (int i = 0; i < head->e_phnum; i++)
        if (part[i].p_type == PT_LOAD && part[i].p_flags & PF_X)
            if (mprotect(base + part[i].p_vaddr, (part[i].p_memsz + 4095) & ~4095ul, PROT_READ | PROT_EXEC)) fail("mprotect");
    return base;
}

// Calls `f(out, secret, theirs)` as compiled Rattle does, then goes `extra` times round an empty loop, and returns the ticks
// for both. Rattle keeps r15 for the lowest place that the stack may reach. Zero means that there is no limit.
__attribute__((noinline)) static uint64_t timed(void *f, uint8_t *out, const uint8_t *secret, const uint8_t *theirs, uint64_t extra) {
    uint64_t ticks;
    register uint64_t r8 __asm__("r8") = extra;
    register void *r9 __asm__("r9") = f;
    __asm__ volatile(
        "lea -128(%%rsp), %%rsp\n push %%rbx\n push %%rbp\n push %%r12\n push %%r13\n push %%r14\n push %%r15\n"
        "mov %%rsp, %%rbp\n sub $128, %%rsp\n and $-16, %%rsp\n push %%rbp\n push %%r8\n sub $16, %%rsp\n"
        "xor %%r14d, %%r14d\n xor %%r15d, %%r15d\n mov %%rdx, %%r10\n"
        "mfence\n lfence\n rdtsc\n lfence\n shl $32, %%rdx\n or %%rdx, %%rax\n mov %%rax, (%%rsp)\n mov %%r10, %%rdx\n"
        "call *%%r9\n"
        "mov 16(%%rsp), %%r8\n 1: dec %%r8\n jnz 1b\n"
        "rdtscp\n lfence\n shl $32, %%rdx\n or %%rdx, %%rax\n sub (%%rsp), %%rax\n"
        "vzeroupper\n mov 24(%%rsp), %%rsp\n pop %%r15\n pop %%r14\n pop %%r13\n pop %%r12\n pop %%rbp\n pop %%rbx\n lea 128(%%rsp), %%rsp\n"
        : "=a"(ticks), "+D"(out), "+S"(secret), "+d"(theirs), "+r"(r8), "+r"(r9)
        :
        : "rcx", "r10", "r11", "cc", "memory", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",
          "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    return ticks;
}

struct sums { double n, mean, squares; };
static void add(struct sums *s, double x) {
    s->n++;
    double d = x - s->mean;
    s->mean += d / s->n;
    s->squares += d * (x - s->mean);
}
static double welch(const struct sums *s) {
    if (s[0].n < 1000 || s[1].n < 1000) return 0;
    double v = s[0].squares / (s[0].n - 1) / s[0].n + s[1].squares / (s[1].n - 1) / s[1].n;
    return v > 0 ? (s[0].mean - s[1].mean) / sqrt(v) : 0;
}
static int ascending(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static size_t calls;
static uint64_t *ticks, *sorted;
static uint8_t *kind, (*secrets)[32];

// One set of calls. Kind 0 has the fixed secret, or random ones like kind 1 if `alike`, and goes `plant` more times round the loop.
static double set(const char *name, void *f, const uint8_t *fixed, const uint8_t *theirs, int alike, int plant) {
    static uint8_t out[32] __attribute__((aligned(64))), secret[32] __attribute__((aligned(64)));
    for (size_t i = 0; i < calls; i++) {
        kind[i] = next() >> 63;
        for (int j = 0; j < 4; j++) {
            uint64_t word = next();
            memcpy(secrets[i] + 8 * j, &word, 8);
        }
        if (!kind[i] && !alike) memcpy(secrets[i], fixed, 32);
    }
    for (size_t i = 0; i < calls; i++) {
        memcpy(secret, secrets[i], 32);
        uint64_t extra = 64 + (uint64_t)plant * (kind[i] ^ 1);
        ticks[i] = timed(f, out, secret, theirs, extra);
    }
    memcpy(sorted, ticks, calls * sizeof *ticks);
    qsort(sorted, calls, sizeof *sorted, ascending);
    struct sums all[2] = {{0}};
    for (size_t i = 0; i < calls; i++) add(&all[kind[i]], ticks[i]);
    double most = fabs(welch(all)), shift = 0;
    int where = 0;
    for (int c = 1; c <= CUTS; c++) {
        uint64_t cut = sorted[(size_t)((1 - pow(0.5, 10.0 * c / CUTS)) * (calls - 1))];
        struct sums s[2] = {{0}};
        for (size_t i = 0; i < calls; i++)
            if (ticks[i] < cut) add(&s[kind[i]], ticks[i]);
        double t = welch(s);
        if (fabs(t) > most) most = fabs(t), where = c;
        if (c == 20) shift = s[0].mean - s[1].mean;  // the fastest three quarters
    }
    printf("%-34s median %7lu ticks   difference %+8.2f   |t| %7.2f (all calls %6.2f, cut %3d)   %s\n", name, sorted[calls / 2], shift, most,
           fabs(welch(all)), where, most < LIMIT ? "no difference seen" : "DIFFERENT");
    fflush(stdout);
    return most;
}

static void unhex(uint8_t *out, const char *text) {
    for (int i = 0; i < 32; i++) sscanf(text + 2 * i, "%2hhx", out + i);
}

int main(int argc, char **argv) {
    if (argc != 3) fail("measure LIBRARY CALLS");
    calls = strtoul(argv[2], 0, 10);
    ticks = malloc(calls * sizeof *ticks), sorted = malloc(calls * sizeof *sorted), kind = malloc(calls), secrets = malloc(calls * 32);
    if (calls < 10000 || !ticks || !sorted || !kind || !secrets) fail("too few calls, or too little memory");
    if (getrandom(state, sizeof state, 0) != sizeof state) fail("no random numbers");
    printf("seed %016lx %016lx, %zu calls in each set\n", state[0], state[1], calls);
    void *ecdh = load(argv[1]) + ECDH;

    // The example of RFC 7748, section 6.1, shows that the function is called in the right way.
    uint8_t mine[32], theirs[32], shared[32], out[32];
    unhex(mine, "77076d0a7318a57d3c16c17251b26645df4c2f92ebc0992ac177fba51db92c2a");
    unhex(theirs, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    unhex(shared, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    for (int i = 0; i < 1000; i++) timed(ecdh, out, mine, theirs, 64);
    if (memcmp(out, shared, 32)) fail("ecdh doesn't give the result in RFC 7748");

    int found = set("planted, about 200 cycles", ecdh, mine, theirs, 1, 200) >= LIMIT;
    int quiet = set("two kinds drawn alike", ecdh, mine, theirs, 1, 0) < LIMIT;
    int steady = set("ecdh, fixed against random secret", ecdh, mine, theirs, 0, 0) < LIMIT;
    set("planted, about 50 cycles", ecdh, mine, theirs, 1, 50);
    set("planted, about 20 cycles", ecdh, mine, theirs, 1, 20);
    if (!found || !quiet) {
        puts("The test failed its own checks here, so it says nothing about ecdh.");
        return 3;
    }
    puts(steady ? "No difference seen." : "The time of ecdh depends on the secret here, or something that comes with it.");
    return !steady;
}
