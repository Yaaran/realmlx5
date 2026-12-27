/* pthread stand-in for the IOLock calls RxHandoff makes, TEST ONLY. */
#pragma once
#include <pthread.h>
#include <stdint.h>
struct IOLock {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
};
enum { THREAD_UNINT = 0 };
inline IOLock *IOLockAlloc() {
    IOLock *l = new IOLock;
    pthread_mutex_init(&l->mutex, nullptr);
    pthread_cond_init(&l->cond, nullptr);
    return l;
}
inline void IOLockFree(IOLock *l) {
    pthread_mutex_destroy(&l->mutex);
    pthread_cond_destroy(&l->cond);
    delete l;
}
inline void IOLockLock(IOLock *l) {
    pthread_mutex_lock(&l->mutex);
}
inline void IOLockUnlock(IOLock *l) {
    pthread_mutex_unlock(&l->mutex);
}
/* One condition per lock: every event wakes, and every sleeper rechecks. */
inline int IOLockSleep(IOLock *l, void *, uint32_t) {
    return pthread_cond_wait(&l->cond, &l->mutex);
}
inline void IOLockWakeup(IOLock *l, void *, bool) {
    pthread_cond_broadcast(&l->cond);
}
