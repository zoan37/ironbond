// Minimal newlib hooks: a bump heap for malloc (secp256k1's context) and stubs
// that fail. No filesystem, no stdout; logs go through hw_transport if anywhere.
#include <errno.h>
#include <stddef.h>
#include <sys/stat.h>

extern char end;      // from the linker script: start of the heap
extern char _estack;  // top of RAM; the stack grows down from here
#define STACK_RESERVE (32 * 1024)

void *_sbrk(ptrdiff_t incr)
{
    static char *brk = &end;
    if (brk + incr > &_estack - STACK_RESERVE) {
        errno = ENOMEM;
        return (void *)-1;
    }
    char *prev = brk;
    brk += incr;
    return prev;
}

int _write(int fd, const char *buf, int len) { (void)fd, (void)buf; return len; }
int _read(int fd, char *buf, int len) { (void)fd, (void)buf, (void)len; return 0; }
int _close(int fd) { (void)fd; return -1; }
int _lseek(int fd, int off, int whence) { (void)fd, (void)off, (void)whence; return 0; }
int _fstat(int fd, struct stat *st) { (void)fd; st->st_mode = S_IFCHR; return 0; }
int _isatty(int fd) { (void)fd; return 1; }
int _getpid(void) { return 1; }
int _kill(int pid, int sig) { (void)pid, (void)sig; errno = EINVAL; return -1; }
void _exit(int code) { (void)code; for (;;) { } }
