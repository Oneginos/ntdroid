/* Minimal NT definitions shared across ntdroid. */
#ifndef NTDROID_NT_H
#define NTDROID_NT_H

#include <stdint.h>

typedef int32_t NTSTATUS;

#define STATUS_SUCCESS            ((NTSTATUS)0x00000000)
#define STATUS_NOT_IMPLEMENTED    ((NTSTATUS)0xC0000002)
#define STATUS_ACCESS_VIOLATION   ((NTSTATUS)0xC0000005)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)

/* Fixed user-mode address of KUSER_SHARED_DATA on every Windows build. */
#define KUSER_SHARED_DATA_ADDR    0x7FFE0000ULL

/* 100ns intervals between 1601-01-01 and 1970-01-01. */
#define NT_EPOCH_DELTA            116444736000000000ULL

#endif
