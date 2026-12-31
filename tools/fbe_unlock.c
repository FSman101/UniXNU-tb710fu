#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t cap_flag;
    uint64_t size;
    char* ptr;
} sstring;

static sstring make_str(const char* s) {
    sstring r;
    r.cap_flag = 65ULL;
    r.size = strlen(s);
    r.ptr = (char*)s;
    return r;
}

extern int Decrypt_DE(void);
extern uint8_t call_Decrypt_User(uint32_t user_id, const sstring* password) __asm__("Decrypt_User");

int main(int argc, char** argv) {
    const char* pw = (argc > 1) ? argv[1] : "!";
    printf("FBE_UNLOCK step1: calling Decrypt_DE()\n");
    fflush(stdout);
    int de = Decrypt_DE();
    printf("FBE_UNLOCK Decrypt_DE returned %d\n", de);
    fflush(stdout);
    printf("FBE_UNLOCK step2: calling Decrypt_User(0, ...)\n");
    fflush(stdout);
    sstring s_pw = make_str(pw);
    uint8_t ce = call_Decrypt_User(0, &s_pw);
    printf("FBE_UNLOCK Decrypt_User returned %d\n", ce);
    fflush(stdout);
    return (de && ce) ? 0 : 1;
}
