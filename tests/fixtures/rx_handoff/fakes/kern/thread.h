#pragma once
#include <pthread.h>
typedef pthread_t thread_t;
typedef int wait_result_t;
typedef void (*thread_continue_t)(void *, wait_result_t);
#ifndef KERN_SUCCESS
#define KERN_SUCCESS 0
#endif
inline int fake_thread_failures = 0; /* fail the Nth start from now; 0 = never */
struct FakeThreadStart {
    thread_continue_t entry;
    void *argument;
};
inline void *fake_thread_main(void *raw) {
    FakeThreadStart s = *static_cast<FakeThreadStart *>(raw);
    delete static_cast<FakeThreadStart *>(raw);
    s.entry(s.argument, 0);
    return nullptr;
}
inline int kernel_thread_start(thread_continue_t entry, void *argument, thread_t *out) {
    if (fake_thread_failures && !--fake_thread_failures) return 5;
    auto *s = new FakeThreadStart{entry, argument};
    if (pthread_create(out, nullptr, fake_thread_main, s)) {
        delete s;
        return 5;
    }
    pthread_detach(*out);
    return KERN_SUCCESS;
}
inline void thread_deallocate(thread_t) {}
inline thread_t current_thread() {
    return pthread_self();
}
inline void thread_terminate(thread_t) {}
