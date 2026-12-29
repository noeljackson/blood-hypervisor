#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define BHV_MAX_VCPUS 64

static pthread_t g_vcpu_threads[BHV_MAX_VCPUS];
static _Atomic uint32_t g_vcpu_registered[BHV_MAX_VCPUS];
static _Atomic uint32_t g_shutdown = 0;
static _Atomic uint32_t g_paused = 0;
static _Atomic uint32_t g_paused_count = 0;
static _Atomic uint32_t g_num_vcpus = 0;
static _Atomic uint32_t g_desired_vcpus = 0;
static _Atomic uint32_t g_max_vcpus = 0;

static void futex_wait_timeout(_Atomic uint32_t *addr, uint32_t expected, long nsec) {
    struct timespec ts = { .tv_sec = 0, .tv_nsec = nsec };
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAIT_PRIVATE, expected, &ts, NULL, 0);
}

static void futex_wait(_Atomic uint32_t *addr, uint32_t expected) {
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAIT_PRIVATE, expected, NULL, NULL, 0);
}

static void futex_wake_all(_Atomic uint32_t *addr) {
    syscall(SYS_futex, (uint32_t *)addr, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0);
}

static void bhv_sigusr1_handler(int sig) {
    (void)sig;
}

void bhv_vcpu_signals_init(uint32_t num_vcpus) {
    atomic_store(&g_shutdown, 0);
    atomic_store(&g_paused, 0);
    atomic_store(&g_paused_count, 0);
    atomic_store(&g_num_vcpus, num_vcpus);
    for (uint32_t i = 0; i < BHV_MAX_VCPUS; i++) {
        atomic_store(&g_vcpu_registered[i], 0);
    }
    struct sigaction sa;
    sa.sa_handler = bhv_sigusr1_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // Deliberately no SA_RESTART so KVM_RUN returns -1/EINTR
    sigaction(SIGUSR1, &sa, NULL);
}

void bhv_vcpu_register_self(uint32_t vcpu_id) {
    if (vcpu_id < BHV_MAX_VCPUS) {
        g_vcpu_threads[vcpu_id] = pthread_self();
        atomic_store_explicit(&g_vcpu_registered[vcpu_id], 1, memory_order_release);
    }
}

void bhv_vcpu_kick_all(void) {
    uint32_t n = atomic_load_explicit(&g_num_vcpus, memory_order_acquire);
    if (n > BHV_MAX_VCPUS) n = BHV_MAX_VCPUS;
    for (uint32_t i = 0; i < n; i++) {
        if (atomic_load_explicit(&g_vcpu_registered[i], memory_order_acquire)) {
            pthread_kill(g_vcpu_threads[i], SIGUSR1);
        }
    }
}

void bhv_request_shutdown(void) {
    atomic_store_explicit(&g_shutdown, 1, memory_order_release);
    futex_wake_all(&g_paused);
    futex_wake_all(&g_paused_count);
    futex_wake_all(&g_desired_vcpus);
    bhv_vcpu_kick_all();
}

void bhv_vcpu_set_desired(uint32_t desired, uint32_t max_vcpus) {
    if (max_vcpus > BHV_MAX_VCPUS) max_vcpus = BHV_MAX_VCPUS;
    if (desired < 1) desired = 1;
    if (desired > max_vcpus) desired = max_vcpus;
    atomic_store_explicit(&g_max_vcpus, max_vcpus, memory_order_release);
    atomic_store_explicit(&g_desired_vcpus, desired, memory_order_release);
    atomic_store_explicit(&g_num_vcpus, desired, memory_order_release);
    futex_wake_all(&g_desired_vcpus);
}

uint32_t bhv_vcpu_get_desired(void) {
    return atomic_load_explicit(&g_desired_vcpus, memory_order_acquire);
}

uint32_t bhv_vcpu_get_max(void) {
    return atomic_load_explicit(&g_max_vcpus, memory_order_acquire);
}

// Park hotplug AP vCPU until desired_vcpus > vcpu_id or shutdown.
// Returns 1 if onlined, 0 if VM is shutting down.
uint32_t bhv_vcpu_wait_online(uint32_t vcpu_id) {
    for (;;) {
        if (atomic_load_explicit(&g_shutdown, memory_order_acquire)) return 0;
        uint32_t cur = atomic_load_explicit(&g_desired_vcpus, memory_order_acquire);
        if (vcpu_id < cur) return 1;
        futex_wait(&g_desired_vcpus, cur);
    }
}

uint32_t bhv_is_shutdown(void) {
    return atomic_load_explicit(&g_shutdown, memory_order_acquire);
}

void bhv_set_paused(uint32_t paused) {
    atomic_store_explicit(&g_paused, paused, memory_order_release);
    if (paused) {
        bhv_vcpu_kick_all();
    } else {
        futex_wake_all(&g_paused);
    }
}

uint32_t bhv_is_paused(void) {
    return atomic_load_explicit(&g_paused, memory_order_acquire);
}

void bhv_vcpu_enter_pause_barrier(void) {
    uint32_t prev = atomic_fetch_add_explicit(&g_paused_count, 1, memory_order_acq_rel);
    uint32_t n = atomic_load_explicit(&g_num_vcpus, memory_order_acquire);
    if (prev + 1 >= n) {
        futex_wake_all(&g_paused_count);
    }
    while (atomic_load_explicit(&g_paused, memory_order_acquire) &&
           !atomic_load_explicit(&g_shutdown, memory_order_acquire)) {
        futex_wait(&g_paused, 1);
    }
    atomic_fetch_sub_explicit(&g_paused_count, 1, memory_order_acq_rel);
}

uint32_t bhv_wait_all_vcpus_paused(uint32_t timeout_ms) {
    uint32_t n = atomic_load_explicit(&g_num_vcpus, memory_order_acquire);
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        uint32_t cur = atomic_load_explicit(&g_paused_count, memory_order_acquire);
        if (cur >= n) return 1;
        bhv_vcpu_kick_all();
        // Wait up to 200 us on futex before re-kicking (handles race before KVM_RUN entry)
        futex_wait_timeout(&g_paused_count, cur, 200000L);
        clock_gettime(CLOCK_MONOTONIC, &now);
        uint64_t elapsed_ms = (uint64_t)(now.tv_sec - start.tv_sec) * 1000ULL
                            + (uint64_t)(now.tv_nsec - start.tv_nsec) / 1000000ULL;
        if (elapsed_ms >= timeout_ms) return 0;
    }
}
