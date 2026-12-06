// Minimal newlib hooks: a bump heap for malloc (secp256k1's context) and stubs
// that fail. No filesystem, no stdout; logs go through hw_transport if anywhere.
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

// Strong overrides provided by firmware/ui/fault.c and hw_stm32.c in the main app;
// weak fallbacks in bootloader / minimal targets.
void __attribute__((weak)) ironbond_emergency_scrub(void) {}
void __attribute__((weak, noreturn)) hw_fatal_scrub_and_reset(void);
void __attribute__((weak, noreturn)) hw_fatal_scrub_and_reset(void)
{
#if defined(__arm__) || defined(__thumb__)
    __asm__ __volatile__("cpsid i" ::: "memory");
#endif
    ironbond_emergency_scrub();
    for (;;) {
    }
}

extern char _heap_start;  // linker script: start of heap
extern char _heap_end;    // linker script: exclusive end of heap (== _stack_limit == MSPLIM)

void *_sbrk(ptrdiff_t incr)
{
    // Compared as integers: these are linker addresses, not one C object.
    // Bounded strictly by _heap_end (identical to MSPLIM) so heap and stack can never overlap.
    static uintptr_t brk;
    uintptr_t limit = (uintptr_t)&_heap_end;
    if (!brk)
        brk = (uintptr_t)&_heap_start;
    if (incr < 0 || brk > limit || (uintptr_t)incr > limit - brk) {
        errno = ENOMEM;
        return (void *)-1;
    }
    uintptr_t prev = brk;
    brk += (uintptr_t)incr;
    return (void *)prev;
}

int _write(int fd, const char *buf, int len) { (void)fd, (void)buf; return len; }
int _read(int fd, char *buf, int len) { (void)fd, (void)buf, (void)len; return 0; }
int _close(int fd) { (void)fd; return -1; }
int _lseek(int fd, int off, int whence) { (void)fd, (void)off, (void)whence; return 0; }
int _fstat(int fd, struct stat *st) { (void)fd; st->st_mode = S_IFCHR; return 0; }
int _isatty(int fd) { (void)fd; return 1; }
int _getpid(void) { return 1; }
int _kill(int pid, int sig) { (void)pid, (void)sig; errno = EINVAL; return -1; }
void _exit(int code)
{
    (void)code;
    hw_fatal_scrub_and_reset();
}
