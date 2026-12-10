#ifndef NTDROID_SECCOMP_TRAP_H
#define NTDROID_SECCOMP_TRAP_H

/* Route every svc executed inside the Windows arena to ntd_dispatch. */
int seccomp_trap_install(void);

#endif
