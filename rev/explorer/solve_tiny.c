/* Tiny maze solver using raw syscalls - no libc */
#include <linux/ioctl.h>

#define SYS_read    0
#define SYS_write   1
#define SYS_open    2
#define SYS_close   3
#define SYS_ioctl   16
#define SYS_exit    60

#define O_RDWR 2

static long syscall1(long n, long a) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a) : "rcx", "r11", "memory");
    return ret;
}
static long syscall2(long n, long a, long b) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b) : "rcx", "r11", "memory");
    return ret;
}
static long syscall3(long n, long a, long b, long c) {
    long ret;
    register long r10 __asm__("r10") = 0;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10) : "rcx", "r11", "memory");
    return ret;
}

static int my_open(const char *path, int flags) {
    return syscall2(SYS_open, (long)path, flags);
}
static int my_ioctl(int fd, unsigned long cmd, void *arg) {
    return syscall3(SYS_ioctl, fd, cmd, (long)arg);
}
static void my_write(int fd, const void *buf, int len) {
    syscall3(SYS_write, 1, (long)buf, len);
}
static void my_exit(int code) {
    syscall1(SYS_exit, code);
}

static void putstr(const char *s) {
    int len = 0;
    while (s[len]) len++;
    my_write(1, s, len);
}

static void puthex(unsigned char c) {
    char hex[3];
    const char *h = "0123456789abcdef";
    hex[0] = h[(c >> 4) & 0xf];
    hex[1] = h[c & 0xf];
    hex[2] = 0;
    putstr(hex);
}

static void putint(int v) {
    if (v < 0) { putstr("-"); v = -v; }
    char buf[12];
    int i = 11;
    buf[i] = 0;
    if (v == 0) { buf[--i] = '0'; }
    while (v > 0) { buf[--i] = '0' + (v % 10); v /= 10; }
    putstr(&buf[i]);
}

int opposite[6] = {2, 3, 0, 1, 5, 4};
int dx[6] = {1, 0, -1, 0, 0, 0};
int dy[6] = {0, 1, 0, -1, 0, 0};
int dz[6] = {0, 0, 0, 0, 1, -1};

#define OFFSET 50
#define DIM 100

static char visited[DIM][DIM][DIM];
static char bad_cells[DIM][DIM][DIM];
static int path[10000];
static int dir_stack[10000];

typedef struct { int x, y, z; } Pos;
static Pos pos_stack[10001];

void _start(void) {
    const char *devpath = "/dev/challenge";
    int fd = my_open(devpath, O_RDWR);
    if (fd < 0) {
        putstr("open failed\n");
        my_exit(1);
    }

    int attempt = 0;
    while (attempt < 50) {
        attempt++;
        putstr("A"); putint(attempt); putstr("\n");

        if (attempt > 1) {
            my_ioctl(fd, 0x6489, 0);
            int status = 0;
            my_ioctl(fd, 0x80046485, &status);
            if (status != 0) {
                // Reset didn't work, reopen
                syscall1(SYS_close, fd);
                fd = my_open(devpath, O_RDWR);
                if (fd < 0) my_exit(1);
                // Clear bad_cells too since new maze
                for (int i = 0; i < DIM*DIM*DIM; i++) ((char*)bad_cells)[i] = 0;
            }
        }

        // Clear visited
        for (int i = 0; i < DIM*DIM*DIM; i++) ((char*)visited)[i] = 0;
        for (int i = 0; i < 10000; i++) dir_stack[i] = 0;

        int depth = 0;
        Pos cur = {0, 0, 0};
        visited[OFFSET][OFFSET][OFFSET] = 1;
        pos_stack[0] = cur;

        while (1) {
            int status = 0;
            my_ioctl(fd, 0x80046485, &status);

            if (status == 1) {
                putstr("WIN\n");
                char flag[128];
                for (int i = 0; i < 128; i++) flag[i] = 0;
                my_ioctl(fd, 0x80406487, flag);
                putstr(flag);
                putstr("\n");
                my_exit(0);
            }

            if (status != 0) {
                // Decoy
                bad_cells[cur.x+OFFSET][cur.y+OFFSET][cur.z+OFFSET] = 1;
                break;
            }

            int walls = 0;
            my_ioctl(fd, 0x80046486, &walls);

            int moved = 0;
            for (int d = dir_stack[depth]; d < 6; d++) {
                if (!(walls & (1 << d))) continue;
                Pos next = cur;
                next.x += dx[d]; next.y += dy[d]; next.z += dz[d];
                int nx = next.x+OFFSET, ny = next.y+OFFSET, nz = next.z+OFFSET;
                if (nx<0||ny<0||nz<0||nx>=DIM||ny>=DIM||nz>=DIM) continue;
                if (visited[nx][ny][nz]) continue;
                if (bad_cells[nx][ny][nz]) continue;

                dir_stack[depth] = d + 1;
                int dir = d;
                my_ioctl(fd, 0x40046488, &dir);
                visited[nx][ny][nz] = 1;
                path[depth] = d;
                cur = next;
                depth++;
                dir_stack[depth] = 0;
                pos_stack[depth] = cur;
                moved = 1;
                break;
            }

            if (!moved) {
                if (depth == 0) break;
                depth--;
                int back = opposite[path[depth]];
                my_ioctl(fd, 0x40046488, &back);
                cur = pos_stack[depth];
            }
        }
    }

    putstr("FAIL\n");
    my_exit(1);
}
