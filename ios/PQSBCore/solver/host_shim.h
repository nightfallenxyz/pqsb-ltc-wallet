/* host_shim.h: lets search.cu compile and run on a CPU.
 *
 * The solver has one code path. With nvcc it runs on the GPU. With g++ and -DQSB_HOST_BUILD this header stands in
 * for CUDA: device memory is host memory, and a kernel launch is a loop over the same kernel function on a few
 * threads.
 */
#ifndef QSB_HOST_SHIM_H
#define QSB_HOST_SHIM_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <atomic>
#include <thread>
#include <vector>

#define __device__
#define __global__
#define __constant__ static const
#define __forceinline__ inline
#define __noinline__ __attribute__((noinline))

static inline uint64_t __umul64hi(uint64_t a, uint64_t b) { return (uint64_t)(((unsigned __int128)a * b) >> 64); }

/* ---- the few CUDA runtime calls the solver makes */
typedef int cudaError_t;
enum { cudaSuccess = 0, cudaMemcpyHostToDevice = 1, cudaMemcpyDeviceToHost = 2, cudaLimitStackSize = 0 };
static inline cudaError_t cudaMalloc(void **p, size_t n) { *p = malloc(n ? n : 1); return *p ? cudaSuccess : 2; }
static inline cudaError_t cudaFree(void *p) { free(p); return cudaSuccess; }
static inline cudaError_t cudaMemcpy(void *dst, const void *src, size_t n, int) { memcpy(dst, src, n); return cudaSuccess; }
static inline cudaError_t cudaDeviceSynchronize() { return cudaSuccess; }
static inline cudaError_t cudaGetLastError() { return cudaSuccess; }
static inline cudaError_t cudaSetDevice(int) { return cudaSuccess; }
static inline cudaError_t cudaDeviceSetLimit(int, size_t) { return cudaSuccess; }
static inline const char *cudaGetErrorString(cudaError_t) { return "host build"; }
static inline uint32_t atomicAdd(uint32_t *p, uint32_t v) { return __sync_fetch_and_add(p, v); }

struct qsb_dim { unsigned x; };
static thread_local qsb_dim blockIdx, threadIdx, blockDim;
static int qsb_host_threads = 1;

/* The launch's grid x block GPU threads, as one range of indices cut into one consecutive share for each worker. Not
 * whole blocks a worker: a launch of mode 8 with runs is often a single block (1,024 tries in runs of 8 is 128 GPU
 * threads), and then all but one worker sat idle. The kernels share nothing within a block, so any split is right. */
template <class F> static void qsb_host_launch(unsigned grid, unsigned block, F body) {
    uint64_t total = (uint64_t)grid * block;
    uint64_t workers = (uint64_t)qsb_host_threads < total ? (uint64_t)qsb_host_threads : total;
    if (workers == 0) return;
    uint64_t share = (total + workers - 1) / workers;
    std::vector<std::thread> pool;
    for (uint64_t w = 0; w < workers; w++)
        pool.emplace_back([=]() {
            blockDim.x = block;
            uint64_t end = (w + 1) * share < total ? (w + 1) * share : total;
            for (uint64_t i = w * share; i < end; i++) {
                blockIdx.x = (unsigned)(i / block); threadIdx.x = (unsigned)(i % block);
                body();
            }
        });
    for (auto &th : pool) th.join();
}
#define QSB_LAUNCH(kernel, grid, block, ...) qsb_host_launch(grid, block, [&]() { kernel(__VA_ARGS__); })

/* The CPU builds also search several tries at a time (cpu_wide.h): search.cu includes that file when this is defined.
 * metal_shim.h does not define it, so the Metal build's host code stays as it was. */
#define QSB_CPU_WIDE 1

/* A launch of cpu_wide.h: the tries 0 .. total - 1 in pieces of `piece` tries, which the workers take one after another
 * until none is left, body(worker, feed). With one consecutive share a worker instead, a launch waited for the worker
 * on its slowest core while the others had finished: on 4 vCPUs of a shared machine a fifth to a quarter of the time. */
struct qsb_feed {
    std::atomic<uint64_t> next;
    uint64_t total, piece;
};
static inline int qsb_feed_take(qsb_feed *f, uint64_t *from, uint64_t *to) {
    uint64_t a = f->next.fetch_add(f->piece, std::memory_order_relaxed);
    if (a >= f->total) return 0;
    *from = a;
    *to = f->total - a < f->piece ? f->total : a + f->piece;
    return 1;
}
template <class F> static void qsb_host_parallel(uint64_t total, uint64_t piece, F body) {
    qsb_feed feed;
    feed.next = 0; feed.total = total; feed.piece = piece;
    uint64_t pieces = (total + piece - 1) / piece;
    uint64_t workers = (uint64_t)qsb_host_threads < pieces ? (uint64_t)qsb_host_threads : pieces;
    std::vector<std::thread> pool;
    for (uint64_t w = 0; w < workers; w++) pool.emplace_back([&feed, body, w]() { body((unsigned)w, &feed); });
    for (auto &th : pool) th.join();
}

#endif
