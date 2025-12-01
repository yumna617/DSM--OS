//admin.c
#define _POSIX_C_SOURCE 200809L
#include <openssl/evp.h>
#include <openssl/aes.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <errno.h>

#define PAGE_SIZE 4096
#define NUM_PAGES 16
#define MAX_USERS 16
#define MAX_PEERS 64
#define BACKLOG 16
#define TRANSFER_TIMEOUT_SEC 8

typedef struct {
    char username[64];
    char password[64];
    int can_write;
    int peer_id;
} user_t;

typedef struct {
    int peer_id;
    char ip[64];
    int port;
    int connected;
} peerinfo_t;

/* Admin state */
static int page_exists[NUM_PAGES] = {0};
static unsigned char pages[NUM_PAGES][PAGE_SIZE];
static int page_owner[NUM_PAGES];
static user_t users[MAX_USERS];
static int user_count = 0;

static peerinfo_t peers[MAX_PEERS];
static int peer_count = 0;

static pthread_mutex_t admin_lock = PTHREAD_MUTEX_INITIALIZER;

// Enhanced page state tracking
typedef struct {
    int transfer_lock;      // 0=free, peer_id=locked for transfer
    int pending_invalidate; // 1=invalidations in progress
    int read_count;         // Number of active readers
} page_state_t;

static page_state_t page_states[NUM_PAGES];

/* helpers */
static void trimnl(char *s) { char *p = strchr(s, '\n'); if (p) *p = 0; }

/* Check if peer is reachable */
static int is_peer_reachable(const char *ip, int port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;

    struct timeval timeout;
    timeout.tv_sec = 3;
    timeout.tv_usec = 0;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    int result = connect(s, (struct sockaddr*)&addr, sizeof(addr)) == 0;
    close(s);
    return result;
}

int validate_user(char *u, char *p){
    FILE *fp = fopen("users.txt", "r");
    if(!fp){
        printf("[ADMIN] ERROR: users.txt missing!!\n");
        return 0;
    }

    char usr[64], pwd[64];
    while(fscanf(fp, "%63s %63s", usr, pwd) == 2){
        if(strcmp(u,usr)==0 && strcmp(p,pwd)==0){
            fclose(fp);
            return 1;
        }
    }
    fclose(fp);
    return 0;
}
/* init users and pages */
static void init_admin_state(void) {
  pthread_mutex_lock(&admin_lock);
    user_count = 0;
    for (int i = 0; i < NUM_PAGES; ++i) {
        snprintf((char*)pages[i], PAGE_SIZE, "ADMIN_PAGE_%d_INITIAL", i);
        page_owner[i] = -1;
        page_exists[i] = 1;
        page_states[i].transfer_lock = 0;
        page_states[i].pending_invalidate = 0;
        page_states[i].read_count = 0;
    }
    pthread_mutex_unlock(&admin_lock);                                                                                                                        
}

/* find user by username */
static int find_user_index(const char *username) {
    for (int i = 0; i < user_count; ++i) if (strcmp(users[i].username, username) == 0) return i;
    return -1;
}

/* register a peer: return peer_id or -1 */
static int register_peer(const char *ip, int port, int user_index) {
    pthread_mutex_lock(&admin_lock);
    if (peer_count >= MAX_PEERS) { pthread_mutex_unlock(&admin_lock); return -1; }
    int pid = peer_count + 1;
    peers[peer_count].peer_id = pid;
    strncpy(peers[peer_count].ip, ip, sizeof(peers[peer_count].ip)-1);
    peers[peer_count].port = port;
    peers[peer_count].connected = 1;
    peer_count++;
    if (user_index >= 0 && user_index < user_count) users[user_index].peer_id = pid;
    pthread_mutex_unlock(&admin_lock);
    return pid;
}

/* find peer index by id */
static int peer_index_by_id(int pid) {
    for (int i = 0; i < peer_count; ++i) if (peers[i].peer_id == pid) return i;
    return -1;
}

/* convenience: send text message to peer */
static int send_text_to_peer(const char *ip, int port, const char *msg) {
    int s = socket(AF_INET, SOCK_STREAM, 0); if (s < 0) return -1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET; addr.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) <= 0) { close(s); return -1; }
    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(s); return -1; }
    write(s, msg, strlen(msg));
    close(s);
    return 0;
}

/* read exactly n bytes from fd */
static ssize_t read_nbytes(int fd, void *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, (char*)buf + off, n - off);
        if (r <= 0) return -1;
        off += r;
    }
    return off;
}

/* Check if page is available for operations */
static int is_page_available_for_read(int page) {
    return page_states[page].transfer_lock == 0 && page_states[page].pending_invalidate == 0;
}

static int is_page_available_for_write(int page, int requester_pid) {
    // Page is available if not locked OR locked by the same requester (retry case)
    return (page_states[page].transfer_lock == 0 || page_states[page].transfer_lock == requester_pid);
}

/* broadcast INVALIDATE to all peers except exclude_pid and wait for completion */
static int broadcast_invalidate_and_wait(int page, int exclude_pid, int new_owner_pid) {
    pthread_mutex_lock(&admin_lock);

    // Mark that invalidations are in progress
    page_states[page].pending_invalidate = 1;

    printf("[ADMIN] Broadcasting INVALIDATE for page %d (excluding peer %d)\n", page, exclude_pid);

    // Count how many peers we need to invalidate
    int peers_to_invalidate = 0;
    for (int i = 0; i < peer_count; ++i) {
        if (!peers[i].connected) continue;
        if (peers[i].peer_id == exclude_pid) continue;
        if (peers[i].peer_id == new_owner_pid) continue;
        peers_to_invalidate++;
    }

    // Send invalidations
    for (int i = 0; i < peer_count; ++i) {
        if (!peers[i].connected) continue;
        if (peers[i].peer_id == exclude_pid) continue;
        if (peers[i].peer_id == new_owner_pid) continue;

        char msg[128];
        snprintf(msg, sizeof(msg), "INVALIDATE %d\n", page);
        printf("[ADMIN] Sending INVALIDATE to Peer %d at %s:%d\n",
               peers[i].peer_id, peers[i].ip, peers[i].port);
        send_text_to_peer(peers[i].ip, peers[i].port, msg);
    }

    pthread_mutex_unlock(&admin_lock);

    // Wait for invalidations to complete - in a real system you'd wait for ACKs
    // For now, we'll wait a reasonable time
    usleep(300000); // 300ms for invalidations to propagate

    pthread_mutex_lock(&admin_lock);
    page_states[page].pending_invalidate = 0;
    pthread_mutex_unlock(&admin_lock);

    return 1;
}

/* handle single connection from peer */
static void *handle_connection(void *arg) {
    int fd = (intptr_t)arg;
    char buf[8192];
    ssize_t n = read(fd, buf, sizeof(buf)-1);
    if (n <= 0) { close(fd); return NULL; }
    buf[n] = 0; trimnl(buf);

    char cmd[64];
    if (sscanf(buf, "%63s", cmd) < 1) { close(fd); return NULL; }

    /* AUTH <username> <password> */
    if (strcmp(cmd, "AUTH") == 0) {
        char u[64], p[64];
        if (sscanf(buf + 5, "%63s %63s", u, p) == 2) {
            pthread_mutex_lock(&admin_lock);
            int ui = find_user_index(u);
            
            if (ui >= 0) {
                // Existing user - check password
                if (strcmp(users[ui].password, p) == 0) {
                    dprintf(fd, "AUTH_OK\n");
                } else {
                    dprintf(fd, "AUTH_FAIL\n");
                }
            } else {
                // New user - create dynamically with write permissions by default
                if (user_count < MAX_USERS) {
                    strncpy(users[user_count].username, u, sizeof(users[user_count].username)-1);
                    strncpy(users[user_count].password, p, sizeof(users[user_count].password)-1);
                    users[user_count].can_write = 1;  // Grant write permissions by default
                    users[user_count].peer_id = -1;
                    user_count++;
                    printf("[ADMIN] Created new user: %s\n", u);
                    dprintf(fd, "AUTH_OK\n");
                } else {
                    dprintf(fd, "AUTH_FAIL\n");
                }
            }
            pthread_mutex_unlock(&admin_lock);
        } else {
            dprintf(fd, "AUTH_FAIL\n");
        }
        close(fd); return NULL;
    }

    /* REGISTER <listen_port> */
    if (strcmp(cmd, "REGISTER") == 0) {
        int port = 0;
        if (sscanf(buf + 9, "%d", &port) == 1 && port > 0) {
            struct sockaddr_in sa; socklen_t sl = sizeof(sa);
            getpeername(fd, (struct sockaddr*)&sa, &sl);
            char ipstr[64]; inet_ntop(AF_INET, &sa.sin_addr, ipstr, sizeof(ipstr));
            int user_index = -1;
            for (int i = 0; i < user_count; ++i) if (users[i].peer_id == -1) { user_index = i; break; }
            int pid = register_peer(ipstr, port, user_index);
            if (pid < 0) dprintf(fd, "REGISTER_FAIL\n");
            else dprintf(fd, "REGISTER_OK %d\n", pid);
        } else {
            dprintf(fd, "REGISTER_FAIL\n");
        }
        close(fd); return NULL;
    }

    /* READ <page> */
    if (strcmp(cmd, "READ") == 0) {
        int page = -1;
        if (sscanf(buf + 5, "%d", &page) == 1 && page >= 0 && page < NUM_PAGES) {
            pthread_mutex_lock(&admin_lock);

            // Check if page is currently being transferred or invalidated
            if (!is_page_available_for_read(page)) {
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "ERR_PAGE_BUSY\n");
                close(fd);
                return NULL;
            }

            // Increment read count
            page_states[page].read_count++;

            int owner = page_owner[page];
            //printf("[ADMIN DEBUG] READ page %d: owner=%d, readers=%d\n", page, owner, page_states[page].read_count);

            if (owner == -1) {
                int len = strnlen((char*)pages[page], PAGE_SIZE);
                dprintf(fd, "PAGE %d %d\n", page, len);
                if (len > 0) write(fd, pages[page], len);
                page_states[page].read_count--;
                pthread_mutex_unlock(&admin_lock);
                close(fd); return NULL;
            }
            int pidx = peer_index_by_id(owner);
            pthread_mutex_unlock(&admin_lock);

            if (pidx < 0) {
                printf("[ADMIN ERROR] No peer found for owner %d\n", owner);
                pthread_mutex_lock(&admin_lock);
                page_states[page].read_count--;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "ERR_NO_OWNER\n");
                close(fd);
                return NULL;
            }

            if (!is_peer_reachable(peers[pidx].ip, peers[pidx].port)) {
                printf("[ADMIN ERROR] Owner Peer %d is not reachable at %s:%d\n", owner, peers[pidx].ip, peers[pidx].port);
                pthread_mutex_lock(&admin_lock);
                page_states[page].read_count--;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "ERR_OWNER_OFFLINE\n");
                close(fd);
                return NULL;
            }

            //printf("[ADMIN DEBUG] Contacting owner Peer %d at %s:%d\n", owner, peers[pidx].ip, peers[pidx].port);
            int s = socket(AF_INET, SOCK_STREAM, 0);
            if (s < 0) {
                printf("[ADMIN ERROR] Failed to create socket\n");
                pthread_mutex_lock(&admin_lock);
                page_states[page].read_count--;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "ERR_SOCKET\n");
                close(fd);
                return NULL;
            }

            struct timeval timeout;
            timeout.tv_sec = 5;
            timeout.tv_usec = 0;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

            struct sockaddr_in addr = {0};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(peers[pidx].port);
            inet_pton(AF_INET, peers[pidx].ip, &addr.sin_addr);

            if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
                printf("[ADMIN WARNING] Owner unreachable, using admin copy\n");

                pthread_mutex_lock(&admin_lock);
                int len = strnlen((char*)pages[page], PAGE_SIZE);
                dprintf(fd, "PAGE %d %d\n", page, len);
                if (len > 0) write(fd, pages[page], len);
                page_states[page].read_count--;
                pthread_mutex_unlock(&admin_lock);

                close(s);
                close(fd);
                return NULL;
            }

            char req[64]; snprintf(req, sizeof(req), "SEND_PAGE %d\n", page);
            //printf("[ADMIN DEBUG] Sending SEND_PAGE to owner\n");
            write(s, req, strlen(req));

            usleep(20000);

            char head[256] = {0};
            int hoff = 0;
            int got_newline = 0;

           // printf("[ADMIN DEBUG] Reading header from owner...\n");
            while (hoff < (int)sizeof(head)-1 && !got_newline) {
                ssize_t hr = read(s, head+hoff, 1);
                if (hr < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        /* Treat as busy/unavailable */
                        break;
                    }
                    printf("[ADMIN ERROR] Failed to read header from owner\n");
                    break;
                }
                if (hr == 0) {
                    /* EOF */
                    break;
                }
                if (head[hoff] == '\n') {
                    head[hoff] = 0;
                    got_newline = 1;
                    //printf("[ADMIN DEBUG] Header complete: '%s'\n", head);
                }
                hoff++;
            }

            if (!got_newline) {
                /* If owner replied with nothing or connection closed, try to parse what we got:
                   If head starts with BUSY, return a specific error; otherwise decline cleanly. */
                trimnl(head);
                if (strncmp(head, "BUSY", 4) == 0) {
                   // printf("[ADMIN DEBUG] Owner replied BUSY for page %d\n", page);
                    pthread_mutex_lock(&admin_lock);
                    page_states[page].read_count--;
                    pthread_mutex_unlock(&admin_lock);
                    dprintf(fd, "ERR_OWNER_BUSY\n");
                    close(s); close(fd); return NULL;
                }

                printf("[ADMIN ERROR] Incomplete header from owner: '%s'\n", head);
                pthread_mutex_lock(&admin_lock);
                page_states[page].read_count--;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "ERR_INCOMPLETE_HEADER\n");
                close(s); close(fd); return NULL;
            }

            int p2=-1, len=0;
            if (sscanf(head, "PAGE %d %d", &p2, &len) != 2) {
                printf("[ADMIN ERROR] Bad owner reply format: '%s'\n", head);
                pthread_mutex_lock(&admin_lock);
                page_states[page].read_count--;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "ERR_BAD_OWNER_REPLY\n");
                close(s); close(fd); return NULL;
            }

            if (len < 0 || len > PAGE_SIZE) {
                printf("[ADMIN ERROR] Invalid length from owner: %d\n", len);
                pthread_mutex_lock(&admin_lock);
                page_states[page].read_count--;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "ERR_BAD_LEN\n");
                close(s); close(fd); return NULL;
            }

            unsigned char tmp[PAGE_SIZE] = {0};
            if (len > 0) {
                //printf("[ADMIN DEBUG] Reading %d bytes of page data\n", len);
                ssize_t total_read = 0;
                while (total_read < len) {
                    ssize_t bytes_read = read(s, tmp + total_read, len - total_read);
                    if (bytes_read <= 0) {
                        printf("[ADMIN ERROR] Failed to read page data: %zd/%d bytes\n", total_read, len);
                        pthread_mutex_lock(&admin_lock);
                        page_states[page].read_count--;
                        pthread_mutex_unlock(&admin_lock);
                        dprintf(fd, "ERR_READ_OWNER_DATA\n");
                        close(s); close(fd); return NULL;
                    }
                    total_read += bytes_read;
                }
                tmp[total_read] = 0;
                //printf("[ADMIN DEBUG] Successfully read %zd bytes: '%.*s'\n", total_read, (int)total_read, tmp);
            }

            dprintf(fd, "PAGE %d %d\n", page, len);
            if (len > 0) {
                write(fd, tmp, len);
            }
            //printf("[ADMIN DEBUG] Successfully forwarded page %d to requester\n", page);

            // Decrement read count
            pthread_mutex_lock(&admin_lock);
            page_states[page].read_count--;
            pthread_mutex_unlock(&admin_lock);

            close(s); close(fd); return NULL;
        } else {
            dprintf(fd, "INVALID_PAGE\n"); close(fd); return NULL;
        }
    }

    /* REQUEST_WRITE <peer_id> <page> */
    if (strcmp(cmd, "REQUEST_WRITE") == 0) {
        int pid = 0, page = -1;
        if (sscanf(buf + 14, "%d %d", &pid, &page) == 2) {
            pthread_mutex_lock(&admin_lock);

            // Check if page is available for write
            if (!is_page_available_for_write(page, pid)) {
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "DENIED PAGE_BUSY\n");
                close(fd);
                return NULL;
            }

            // Lock the page for this transfer
            page_states[page].transfer_lock = pid;

            /* permission check */
            int allowed = 0;
            for (int i = 0; i < user_count; ++i) if (users[i].peer_id == pid) { allowed = users[i].can_write; break; }
            if (!allowed) {
                page_states[page].transfer_lock = 0;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "DENIED NO_WRITE_PRIV\n");
                close(fd);
                return NULL;
            }
            if (page < 0 || page >= NUM_PAGES) {
                page_states[page].transfer_lock = 0;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "DENIED INVALID_PAGE\n");
                close(fd);
                return NULL;
            }

            int current_owner = page_owner[page];

            /* Wait for all current readers to finish */
            int waited = 0;
            while (page_states[page].read_count > 0 && waited < 50) { // 5 second timeout
                pthread_mutex_unlock(&admin_lock);
                usleep(100000); // 100ms
                waited++;
                pthread_mutex_lock(&admin_lock);
            }

            if (page_states[page].read_count > 0) {
                page_states[page].transfer_lock = 0;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "DENIED PAGE_BUSY_READERS\n");
                close(fd);
                return NULL;
            }

            /* quick path: admin or same peer is owner */
            if (current_owner == -1 || current_owner == pid) {
                // First broadcast invalidations BEFORE changing ownership
                pthread_mutex_unlock(&admin_lock);
                broadcast_invalidate_and_wait(page, pid, pid);
                pthread_mutex_lock(&admin_lock);

                // Now update ownership after invalidations are complete
                page_owner[page] = pid;
                page_states[page].transfer_lock = 0;
                pthread_mutex_unlock(&admin_lock);

                dprintf(fd, "APPROVED\n");
                close(fd);
                return NULL;
            }

            /* need to transfer from current_owner -> pid */
            int owner_idx = peer_index_by_id(current_owner);
            int new_idx = peer_index_by_id(pid);
            if (owner_idx < 0 || new_idx < 0) {
                page_states[page].transfer_lock = 0;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "DENIED_PEER_UNKNOWN\n");
                close(fd);
                return NULL;
            }

            char new_ip[64]; int new_port = peers[new_idx].port;
            strncpy(new_ip, peers[new_idx].ip, sizeof(new_ip)-1);

            /* request owner to transfer */
            char transfer_cmd[256];
            snprintf(transfer_cmd, sizeof(transfer_cmd), "TRANSFER %d %s %d\n", page, new_ip, new_port);

            /* send to current owner */
            int send_ok = send_text_to_peer(peers[owner_idx].ip, peers[owner_idx].port, transfer_cmd);
            if (send_ok < 0) {
                page_states[page].transfer_lock = 0;
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "DENIED_TRANSFER_FAILED\n");
                close(fd);
                return NULL;
            }

            /* wait for TRANSFER_ACK (page_owner change) */
            pthread_mutex_unlock(&admin_lock);
            int waited_transfer = 0;
            int success = 0;
            while (waited_transfer < TRANSFER_TIMEOUT_SEC * 10) {
                pthread_mutex_lock(&admin_lock);
                if (page_owner[page] == pid) success = 1;
                pthread_mutex_unlock(&admin_lock);
                if (success) break;
                usleep(100000);
                waited_transfer++;
            }

            if (success) {
                // Broadcast invalidations AFTER ownership transfer is complete
                broadcast_invalidate_and_wait(page, pid, pid);
                dprintf(fd, "APPROVED\n");
            } else {
                dprintf(fd, "DENIED_TRANSFER_TIMEOUT\n");
            }

            // Always unlock the page
            pthread_mutex_lock(&admin_lock);
            page_states[page].transfer_lock = 0;
            pthread_mutex_unlock(&admin_lock);

            close(fd); return NULL;
        } else {
            dprintf(fd, "DENIED_BAD_FORMAT\n"); close(fd); return NULL;
        }
    }

    /* TRANSFER_ACK <peer_id> <page> */
    if (strcmp(cmd, "TRANSFER_ACK") == 0) {
        int pid = 0, page = -1;
        if (sscanf(buf + 12, "%d %d", &pid, &page) == 2) {
            pthread_mutex_lock(&admin_lock);
            if (page >= 0 && page < NUM_PAGES) page_owner[page] = pid;
            pthread_mutex_unlock(&admin_lock);
            dprintf(fd, "ACK_OK\n");
        } else {
            dprintf(fd, "ACK_BAD\n");
        }
        close(fd); return NULL;
    }

    /* OWNED <page> <peer_id> */
    if (strcmp(cmd, "OWNED") == 0) {
        int page = -1, owner_pid = -1;
        if (sscanf(buf + 6, "%d %d", &page, &owner_pid) == 2) {
            if (page >= 0 && page < NUM_PAGES) {
                pthread_mutex_lock(&admin_lock);
                page_owner[page] = owner_pid;
                page_exists[page] = 1;
                printf("[ADMIN] Page %d ownership set to Peer %d\n", page, owner_pid);
                pthread_mutex_unlock(&admin_lock);
                dprintf(fd, "OWNED_ACK\n");
            } else {
                dprintf(fd, "OWNED_INVALID_PAGE\n");
            }
        } else {
            dprintf(fd, "OWNED_BAD_FORMAT\n");
        }
        close(fd); return NULL;
    }

    /* INVALIDATE_ACK <page> */
    if (strcmp(cmd, "INVALIDATE_ACK") == 0) {
        int page = -1;
        if (sscanf(buf + 14, "%d", &page) == 1) {
            printf("[ADMIN] Received INVALIDATE_ACK for page %d\n", page);
            dprintf(fd, "INVALIDATE_ACK_OK\n");
        } else {
            dprintf(fd, "INVALIDATE_ACK_BAD\n");
        }
        close(fd); return NULL;
    }

    /* Unknown command */
    dprintf(fd, "UNKNOWN_CMD\n");
    close(fd);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "Usage: %s <admin_port>\n", argv[0]); exit(1); }
    int port = atoi(argv[1]);
    init_admin_state();

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); exit(1); }
    int opt = 1; setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET; addr.sin_port = htons(port); addr.sin_addr.s_addr = INADDR_ANY;
    if (bind(lfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("bind"); exit(1); }
    listen(lfd, BACKLOG);
    printf("[ADMIN] listening on port %d\n", port); fflush(stdout);

    while (1) {
        struct sockaddr_in cli; socklen_t clilen = sizeof(cli);
        int fd = accept(lfd, (struct sockaddr*)&cli, &clilen);
        if (fd < 0) continue;
        pthread_t th; pthread_create(&th, NULL, handle_connection, (void*)(intptr_t)fd);
        pthread_detach(th);
    }
    close(lfd);
    return 0;
}
