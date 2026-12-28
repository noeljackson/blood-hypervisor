#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <unistd.h>

#define BHV_MAX_VCPUS 64

static pthread_t g_vcpu_threads[BHV_MAX_VCPUS];
static _Atomic uint32_t g_vcpu_registered[BHV_MAX_VCPUS];
static _Atomic uint32_t g_shutdown = 0;
static _Atomic uint32_t g_paused = 0;
static _Atomic uint32_t g_paused_count = 0;
static _Atomic uint32_t g_num_vcpus = 0;

static void bhv_sigusr1_handler(int sig) {
    (void)sig;
    // Empty handler without SA_RESTART so KVM_RUN returns -1/EINTR.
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
    sa.sa_flags = 0; // Deliberately no SA_RESTART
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
    bhv_vcpu_kick_all();
}

uint32_t bhv_is_shutdown(void) {
    return atomic_load_explicit(&g_shutdown, memory_order_acquire);
}

void bhv_set_paused(uint32_t paused) {
    atomic_store_explicit(&g_paused, paused, memory_order_release);
    if (paused) {
        bhv_vcpu_kick_all();
    }
}

uint32_t bhv_is_paused(void) {
    return atomic_load_explicit(&g_paused, memory_order_acquire);
}

void bhv_vcpu_enter_pause_barrier(void) {
    atomic_fetch_add_explicit(&g_paused_count, 1, memory_order_acq_rel);
    while (atomic_load_explicit(&g_paused, memory_order_acquire) &&
           !atomic_load_explicit(&g_shutdown, memory_order_acquire)) {
        usleep(500);
    }
    atomic_fetch_sub_explicit(&g_paused_count, 1, memory_order_acq_rel);
}

uint32_t bhv_wait_all_vcpus_paused(uint32_t timeout_ms) {
    uint32_t n = atomic_load_explicit(&g_num_vcpus, memory_order_acquire);
    for (uint32_t i = 0; i < timeout_ms * 2; i++) {
        if (atomic_load_explicit(&g_paused_count, memory_order_acquire) >= n) {
            return 1;
        }
        bhv_vcpu_kick_all();
        usleep(500);
    }
    return 0;
}
