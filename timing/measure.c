// Times compiled Rattle functions on this processor, and asks whether the time tells one kind of secret from another.
// This is a test in the way of dudect (Reparaz, Balasch and Verbauwhede, 2017), not a proof.
//
//   cc -O2 -o measure timing/measure.c -lm
//   ./measure x25519 x25519/library.elf 500000
//   ./measure mlkem mlkem/library.elf 500000
//
// Every call gets one of two kinds of input, in random order. Welch's t compares the times of the two kinds, for all calls and
// for those below each of 100 cut-offs, which take away the slow calls that something else held up. The limit for |t| is 4.5.
// Before it says anything about a function, it checks itself: a difference that is planted must be found, and two kinds
// with the same inputs must not differ. It only compares means, and tries few secrets.
//
// It exits with 0 if it saw no difference, 1 if it saw one, 2 if it couldn't run, and 3 if it failed its own checks.
#define _GNU_SOURCE
#include <elf.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>

#define LIMIT 4.5
#define CUTS 100
#define POOL 256  // how many inputs of each kind there are to draw from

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

static uint8_t file[1 << 20], *base;

// Puts the file in memory as Linux would.
static void load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) fail("can't open the library");
    size_t size = fread(file, 1, sizeof file, f);
    fclose(f);
    Elf64_Ehdr *head = (Elf64_Ehdr *)file;
    if (size < sizeof *head || memcmp(head->e_ident, ELFMAG, SELFMAG)) fail("not an ELF file");
    Elf64_Phdr *part = (Elf64_Phdr *)(file + head->e_phoff);
    uint64_t end = 0;
    for (int i = 0; i < head->e_phnum; i++)
        if (part[i].p_type == PT_LOAD && part[i].p_vaddr + part[i].p_memsz > end) end = part[i].p_vaddr + part[i].p_memsz;
    end = (end + 4095) & ~4095ul;
    base = mmap(0, end, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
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
}

static void *find(const char *name) {
    Elf64_Ehdr *head = (Elf64_Ehdr *)file;
    Elf64_Shdr *part = (Elf64_Shdr *)(file + head->e_shoff);
    for (int i = 0; i < head->e_shnum; i++) {
        if (part[i].sh_type != SHT_SYMTAB) continue;
        const char *names = (const char *)file + part[part[i].sh_link].sh_offset;
        Elf64_Sym *symbol = (Elf64_Sym *)(file + part[i].sh_offset);
        for (size_t j = 0; j < part[i].sh_size / sizeof *symbol; j++)
            if (!strcmp(names + symbol[j].st_name, name)) return base + symbol[j].st_value;
    }
    fprintf(stderr, "%s: ", name);
    fail("no such function");
    return 0;
}

// A call as compiled Rattle makes it. `r11` is where a large result goes. Rattle keeps r15 for the lowest place that the stack
// may reach: zero means that there is no limit.
struct call {
    const void *rdi, *rsi, *rdx, *rcx, *r8, *r9, *r11, *function;
    uint64_t turns, start, result;
};

// Makes the call, then goes `turns` times round an empty loop, and returns the ticks for both.
__attribute__((noinline)) static uint64_t timed(struct call *c) {
    uint64_t ticks;
    __asm__ volatile(
        "lea -128(%%rsp), %%rsp\n push %%rbx\n push %%rbp\n push %%r12\n push %%r13\n push %%r14\n push %%r15\n"
        "mov %%rsp, %%rbp\n and $-64, %%rsp\n push %%rbp\n push %%rax\n mov %%rax, %%rbx\n"
        "xor %%r14d, %%r14d\n xor %%r15d, %%r15d\n"
        "mfence\n lfence\n rdtsc\n lfence\n shl $32, %%rdx\n or %%rdx, %%rax\n mov %%rax, 72(%%rbx)\n"
        "mov (%%rbx), %%rdi\n mov 8(%%rbx), %%rsi\n mov 16(%%rbx), %%rdx\n mov 24(%%rbx), %%rcx\n"
        "mov 32(%%rbx), %%r8\n mov 40(%%rbx), %%r9\n mov 48(%%rbx), %%r11\n"
        "call *56(%%rbx)\n"
        "mov (%%rsp), %%rbx\n movzbl %%al, %%eax\n mov %%rax, 80(%%rbx)\n mov 64(%%rbx), %%r8\n 1: dec %%r8\n jnz 1b\n"
        "rdtscp\n lfence\n shl $32, %%rdx\n or %%rdx, %%rax\n sub 72(%%rbx), %%rax\n"
        "vzeroupper\n mov 8(%%rsp), %%rsp\n pop %%r15\n pop %%r14\n pop %%r13\n pop %%r12\n pop %%rbp\n pop %%rbx\n"
        "lea 128(%%rsp), %%rsp\n"
        : "=a"(ticks)
        : "a"(c)
        : "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "cc", "memory", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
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

typedef uint64_t __attribute__((may_alias)) words;
static size_t calls;
static uint64_t *ticks, *sorted;
static uint8_t *kind;

// What a function reads: two parts, each at the same place in every call.
struct input { _Alignas(64) uint8_t one[13960], two[1088]; };
static struct input now, *pool[2];
static struct call target;

// One set of calls, each with an input from the pool of its kind. Kind 0 goes `plant` more times round the loop.
static int differs(const char *name, int plant) {
    for (size_t i = 0; i < calls; i++) {
        uint64_t word = next();
        kind[i] = word >> 63;
        // Both inputs are read, and a mask picks one, so that only what is in them differs between the kinds, not where it was.
        const words *a = (const words *)&pool[0][word % POOL], *b = (const words *)&pool[1][word % POOL];
        words *to = (words *)&now, mask = -(uint64_t)kind[i];
        for (size_t j = 0; j < sizeof now / 8; j++) to[j] = (a[j] & ~mask) | (b[j] & mask);
        target.turns = 64 + (uint64_t)plant * (kind[i] ^ 1);
        ticks[i] = timed(&target);
    }
    memcpy(sorted, ticks, calls * sizeof *ticks);
    qsort(sorted, calls, sizeof *sorted, ascending);
    struct sums all[2] = {{0}};
    for (size_t i = 0; i < calls; i++) add(&all[kind[i]], ticks[i]);
    double most = fabs(welch(all));
    struct sums fast[2] = {{0}};
    for (size_t i = 0; i < calls; i++)
        if (ticks[i] < sorted[calls / 10 * 9]) add(&fast[kind[i]], ticks[i]);
    for (int c = 1; c <= CUTS; c++) {
        uint64_t cut = sorted[(size_t)((1 - pow(0.5, 10.0 * c / CUTS)) * (calls - 1))];
        struct sums s[2] = {{0}};
        for (size_t i = 0; i < calls; i++)
            if (ticks[i] < cut) add(&s[kind[i]], ticks[i]);
        if (fabs(welch(s)) > most) most = fabs(welch(s));
    }
    // How far apart the means are for the calls faster than nine tenths of all calls. On a noisy machine that says little.
    printf("%-28s median %7lu ticks, %5.1f apart, largest |t| %6.1f: %s\n", name, sorted[calls / 2],
           fabs(fast[0].mean - fast[1].mean), most, most < LIMIT ? "no difference seen" : "different");
    fflush(stdout);
    return most >= LIMIT;
}

static void randoms(uint8_t *out, size_t size) {
    for (size_t i = 0; i < size; i += 8) {
        uint64_t word = next();
        memcpy(out + i, &word, 8);
    }
}
static void unhex(uint8_t *out, const char *text) {
    for (int i = 0; i < 32; i++) sscanf(text + 2 * i, "%2hhx", out + i);
}
static const void *number(uint64_t n) { return (const void *)n; }

static uint8_t result[32];

// `ecdh(result, secret, theirs)`
static void x25519(struct input *in) {
    randoms(in->one, 32);
    unhex(in->two, "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
}
static void x25519_ready(void) {
    target = (struct call){.rdi = result, .rsi = now.one, .rdx = now.two, .function = find("x25519::curve25519_51::ecdh"), .turns = 1};
    // The example of RFC 7748, section 6.1, shows that the call is made in the right way.
    uint8_t shared[32];
    unhex(shared, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    x25519(&now);
    unhex(now.one, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    timed(&target);
    if (memcmp(result, shared, 32)) fail("ecdh doesn't give the result in RFC 7748");
}

// Makes a new box for the key in `in`, and checks that `decapsulate` gives what was put in, but not if one bit is flipped.
static void fill(struct input *in, int tamper) {
    uint8_t random[32], shared[32];
    randoms(random, 32);
    struct call lock = {.rdi = in->one, .rsi = random, .rdx = shared, .rcx = number(32), .r8 = in->two, .r9 = number(1088),
                        .function = find("mlkem::encapsulate_ex"), .turns = 1};
    timed(&lock);
    if (lock.result) fail("encapsulate_ex failed");
    if (tamper) {
        uint64_t bit = next() % (1088 * 8);
        in->two[bit / 8] ^= 1 << bit % 8;
    }
    now = *in;
    target.turns = 1;
    timed(&target);
    if (target.result || (memcmp(result, shared, 32) != 0) != tamper) fail("decapsulate doesn't give the result that it should");
}
// A new key and a box for it.
static void mlkem(struct input *in) {
    uint8_t seed[64];
    randoms(seed, 64);
    struct call room = {.rdi = number(0), .r11 = in->one, .function = find("mlkem::key::key_allocate"), .turns = 1};
    timed(&room);
    struct call make = {.rdi = seed, .rsi = number(64), .rdx = number(0), .rcx = in->one, .function = find("mlkem::key_set_value"), .turns = 1};
    timed(&make);
    if (make.result || in->one[1] != 3) fail("no key for ML-KEM-768");
    fill(in, 0);
}
static void mlkem_ready(void) {
    target = (struct call){.rdi = now.one, .rsi = now.two, .rdx = number(1088), .rcx = result, .r8 = number(32),
                           .function = find("mlkem::decapsulate"), .turns = 1};
}

int main(int argc, char **argv) {
    if (argc != 4 || (strcmp(argv[1], "x25519") && strcmp(argv[1], "mlkem"))) fail("measure x25519|mlkem LIBRARY CALLS");
    int kem = !strcmp(argv[1], "mlkem");
    void (*draw)(struct input *) = kem ? mlkem : x25519;
    calls = strtoul(argv[3], 0, 10);
    ticks = malloc(calls * sizeof *ticks), sorted = malloc(calls * sizeof *sorted), kind = malloc(calls);
    pool[0] = aligned_alloc(64, POOL * sizeof(struct input)), pool[1] = aligned_alloc(64, POOL * sizeof(struct input));
    if (calls < 10000 || !ticks || !sorted || !kind || !pool[0] || !pool[1]) fail("too few calls, or too little memory");
    memset(pool[0], 0, POOL * sizeof(struct input)), memset(pool[1], 0, POOL * sizeof(struct input));
    if (getrandom(state, sizeof state, 0) != sizeof state) fail("no random numbers");
    printf("%s, seed %016lx %016lx, %zu calls in each set\n", argv[1], state[0], state[1], calls);
    load(argv[2]);
    if (kem) mlkem_ready(); else x25519_ready();

    // First the test itself, with the same inputs for both kinds.
    for (int i = 0; i < POOL; i++) draw(&pool[0][i]), pool[1][i] = pool[0][i];
    int loud = differs("the same for both kinds", 0), least = 0;
    if (differs("planted, about 200 cycles", 200)) {
        least = 200;
        if (differs("planted, about 50 cycles", 50)) least = differs("planted, about 20 cycles", 20) ? 20 : 50;
    }

    for (int i = 0; i < POOL; i++) pool[0][i] = pool[0][0], draw(&pool[1][i]);
    int leaks = differs("one secret against random", 0);
    for (int again = 0; again < 3; again++) {
        draw(&pool[0][0]), draw(&pool[1][0]);
        for (int i = 1; i < POOL; i++) pool[0][i] = pool[0][0], pool[1][i] = pool[1][0];
        leaks |= differs("one secret against another", 0);
    }
    if (kem) {
        // One key and many boxes. Each tampered box is a genuine one with a bit flipped, so both are made from the same numbers.
        // What comes out of it is still another message, so this set can also differ where the time depends on the message.
        static struct input key;
        key = pool[0][0];
        for (int i = 0; i < POOL; i++) {
            uint64_t before[2] = {state[0], state[1]};
            pool[0][i] = pool[1][i] = key;
            fill(&pool[0][i], 0);
            state[0] = before[0], state[1] = before[1];
            fill(&pool[1][i], 1);
        }
        leaks |= differs("genuine against tampered", 0);
    }
    if (!least || loud) {
        puts("The test failed its own checks here, so it says nothing about the function.");
        return 3;
    }
    if (leaks) puts("The time depends on the input here: on the secret, or on something that comes with it.");
    else printf("No difference seen. The smallest planted one that was found was about %d cycles.\n", least);
    return leaks;
}
