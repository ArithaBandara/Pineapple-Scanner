#ifndef SCANNER_H
#define SCANNER_H

#include <pthread.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#define MAX_BANNER_LEN      256
#define DEFAULT_THREADS     50
#define MAX_THREADS         200
#define DEFAULT_TIMEOUT_MS  1000
#define MAX_HOST_LEN        256

typedef struct {
    char target_host[MAX_HOST_LEN];
    struct sockaddr_storage target_addr;
    socklen_t addr_len;
    int  family;

    int *ports;
    int  port_count;

    int  thread_count;
    int  connect_timeout_ms;
    int  read_timeout_ms;

    bool no_history;
} scan_config_t;

typedef struct {
    int port;
} scan_task_t;

typedef struct {
    scan_task_t     *tasks;
    int              capacity;
    int              head;
    int              tail;
    int              count;
    bool             shutting_down;
    pthread_mutex_t  lock;
    pthread_cond_t   not_empty;
} task_queue_t;

void task_queue_init(task_queue_t *q, int capacity);
void task_queue_destroy(task_queue_t *q);
void task_queue_push(task_queue_t *q, scan_task_t task);
bool task_queue_pop(task_queue_t *q, scan_task_t *out);
void task_queue_shutdown(task_queue_t *q);

typedef enum {
    PORT_CLOSED = 0,
    PORT_OPEN,
    PORT_FILTERED
} port_state_t;

typedef struct {
    int          port;
    port_state_t state;
    char         banner[MAX_BANNER_LEN];
} scan_result_t;

typedef struct {
    scan_result_t   *items;
    int              capacity;
    int              count;
    pthread_mutex_t  lock;
} result_store_t;

void result_store_init(result_store_t *rs, int initial_capacity);
void result_store_destroy(result_store_t *rs);
void result_store_add(result_store_t *rs, scan_result_t r);

typedef struct {
    pthread_t             *workers;
    int                     worker_count;
    task_queue_t           *queue;
    result_store_t         *results;
    const scan_config_t    *config;

    pthread_mutex_t         progress_lock;
    int                     completed;
    int                     total;
} thread_pool_t;

thread_pool_t *thread_pool_create(const scan_config_t *cfg,
                                   task_queue_t *queue,
                                   result_store_t *results,
                                   int total_tasks);
void thread_pool_join(thread_pool_t *pool);
void thread_pool_destroy(thread_pool_t *pool);

port_state_t probe_port(const scan_config_t *cfg, int port, int *out_sock);

void grab_banner(const scan_config_t *cfg, int sock, int port,
                  char *out, size_t out_len);

bool history_load_previous(const scan_config_t *cfg, scan_result_t **out_items,
                            int *out_count, time_t *out_when);

void history_save_current(const scan_config_t *cfg, const scan_result_t *items, int count);

void history_print_diff(const scan_result_t *prev, int prev_count, time_t prev_when,
                         const scan_result_t *curr, int curr_count);

int parse_port_spec(const char *spec, int **out_ports);

#endif
