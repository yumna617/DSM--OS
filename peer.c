//peer.c
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/aes.h>

#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <strings.h>
#include <errno.h>

#define PAGE_SIZE 4096
#define NUM_PAGES 16
#define BACKLOG 8

typedef struct {
    unsigned char data[PAGE_SIZE];
    int valid; /* 0 invalid, 1 valid */
} localpage_t;

static localpage_t localpages[NUM_PAGES];
static char admin_ip[64];
static int admin_port;
static int my_listen_port;
static int my_peer_id = -1;
static char username_g[64];
static char password_g[64];

// Add page mutex array declaration
static pthread_mutex_t page_mutex[NUM_PAGES];

/* Additional per-page state: writing flag + mutex + cond */
static int page_writing[NUM_PAGES];
static pthread_mutex_t page_state_mutex[NUM_PAGES];
static pthread_cond_t page_state_cond[NUM_PAGES];

/* helpers */
static void trimnl(char *s) { char *p = strchr(s, '\n'); if (p) *p = 0; }

/* send_all: ensure all bytes are sent */
static int send_all(int fd, const void *buf, size_t len) {
    const char *p = (const char*)buf;
    size_t left = len;
    while (left > 0) {
        ssize_t n = send(fd, p, left, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        p += n;
        left -= n;
    }
    return 0;
}

static ssize_t read_nbytes(int fd, void *buf, size_t n) {
    size_t off = 0;
    char *p = buf;
    while (off < n) {
        ssize_t r = read(fd, p + off, n - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return (ssize_t)off; /* EOF */
        off += r;
    }
    return (ssize_t)off;
}

/* read a line up to and including '\n' (stores terminating '\0', not '\n') */
static ssize_t read_line(int fd, char *buf, size_t maxlen) {
    size_t idx = 0;
    while (idx + 1 < maxlen) {
        char c;
        ssize_t r = read(fd, &c, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) {
            /* EOF */
            if (idx == 0) return 0;
            break;
        }
        buf[idx++] = c;
        if (c == '\n') break;
    }
    buf[idx] = 0;
    return (ssize_t)idx;
}

/* send single-line command to admin and read reply */
static int admin_send_simple(const char *cmd, char *reply, size_t rlen) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(admin_port);
    inet_pton(AF_INET, admin_ip, &addr.sin_addr);

    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(s);
        return -1;
    }

    if (send_all(s, cmd, strlen(cmd)) < 0) {
        close(s);
        return -1;
    }

    /* Only read reply if buffer is provided */
    if (reply != NULL && rlen > 0) {
        ssize_t n = read(s, reply, (ssize_t)rlen - 1);
        if (n > 0) reply[n] = 0;
        else reply[0] = 0;
    } else {
        /* Just read and discard if no buffer provided */
        char dummy[128];
        read(s, dummy, sizeof(dummy) - 1);
    }

    close(s);
    return 0;
}

/* notify admin that we now own a page */
static void notify_admin_page_owned(int page) {
    //printf("[PEER DEBUG] Notifying admin: Peer %d now owns page %d\n", my_peer_id, page);

    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) {
        printf("[PEER DEBUG] Failed to create socket for OWNED notification\n");
        return;
    }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(admin_port);
    inet_pton(AF_INET, admin_ip, &addr.sin_addr);

    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        printf("[PEER DEBUG] Failed to connect to admin for OWNED notification\n");
        close(s);
        return;
    }

    char cmd[128];
    snprintf(cmd, sizeof(cmd), "OWNED %d %d\n", page, my_peer_id);
   // printf("[PEER DEBUG] Sending OWNED command: %s", cmd);
    send_all(s, cmd, strlen(cmd));

    /* Read and discard response */
    char response[128];
    read(s, response, sizeof(response) - 1);

    close(s);
    //printf("[PEER DEBUG] Ownership notification complete\n");
}

/* authenticate with admin */
static int do_auth(void) {
    char cmd[256], reply[128];
    snprintf(cmd, sizeof(cmd), "AUTH %s %s\n", username_g, password_g);
    if (admin_send_simple(cmd, reply, sizeof(reply)) < 0) return -1;
    if (strncmp(reply, "AUTH_OK", 7) == 0) return 0;
    return -1;
}

/* register with admin */
static int do_register(void) {
    char cmd[128], reply[128];
    snprintf(cmd, sizeof(cmd), "REGISTER %d\n", my_listen_port);
    if (admin_send_simple(cmd, reply, sizeof(reply)) < 0) return -1;
    if (strncmp(reply, "REGISTER_OK", 11) == 0) {
        int pid = 0;
        sscanf(reply + 11, "%d", &pid);
        my_peer_id = pid;
        printf("[PEER] registered with admin, peer_id=%d\n", my_peer_id);
        fflush(stdout);
        return 0;
    }
    return -1;
}

/* request write permission */
static int request_write_permission(int page) {
    char cmd[128], reply[128];
    snprintf(cmd, sizeof(cmd), "REQUEST_WRITE %d %d\n", my_peer_id, page);
    if (admin_send_simple(cmd, reply, sizeof(reply)) < 0) return -1;
    if (strncmp(reply, "APPROVED", 8) == 0) return 1;
    return 0;
}

/* notify admin TRANSFER_ACK after receiving PAGE_UPDATE */
static void send_transfer_ack(int page) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return;

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(admin_port);
    inet_pton(AF_INET, admin_ip, &addr.sin_addr);

    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(s);
        return;
    }

    char msg[128];
    snprintf(msg, sizeof(msg), "TRANSFER_ACK %d %d\n", my_peer_id, page);
    send_all(s, msg, strlen(msg));
    close(s);
}

/* send page bytes to a new owner (used by current owner when transferring) */
static int send_page_update_to(const char *new_ip, int new_port, int page) {
    //printf("[PEER DEBUG] Sending PAGE_UPDATE to %s:%d for page %d\n", new_ip, new_port, page);

    /* If currently writing to this page, wait until write completes */
    pthread_mutex_lock(&page_state_mutex[page]);
    while (page_writing[page]) {
        //printf("[PEER DEBUG] send_page_update_to waiting: page %d is being written\n", page);
        pthread_cond_wait(&page_state_cond[page], &page_state_mutex[page]);
    }
    pthread_mutex_unlock(&page_state_mutex[page]);

    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(new_port);
    if (inet_pton(AF_INET, new_ip, &addr.sin_addr) <= 0) {
        close(s);
        return -1;
    }

    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(s);
        return -1;
    }

    pthread_mutex_lock(&page_mutex[page]);
    int len = strnlen((char*)localpages[page].data, PAGE_SIZE);
    char hdr[128];
    int hlen = snprintf(hdr, sizeof(hdr), "PAGE_UPDATE %d %d\n", page, len);
    //printf("[PEER DEBUG] Sending header: %s", hdr);
    if (send_all(s, hdr, (size_t)hlen) < 0) {
        pthread_mutex_unlock(&page_mutex[page]);
        close(s);
        return -1;
    }

    if (len > 0) {
        if (send_all(s, localpages[page].data, (size_t)len) < 0) {
            pthread_mutex_unlock(&page_mutex[page]);
            close(s);
            return -1;
        }
       // printf("[PEER DEBUG] Sent %d bytes of page data\n", len);
    }

    /* After transferring, invalidate local copy so we don't respond to SEND_PAGE */
    localpages[page].valid = 0;
    localpages[page].data[0] = 0;

    pthread_mutex_unlock(&page_mutex[page]);

    close(s);
   // printf("[PEER DEBUG] PAGE_UPDATE completed\n");
    return 0;
}

/* fetch page from admin/owner (with retry on ERR_INCOMPLETE_HEADER) */
static int fetch_page_from_admin(int page) {
    const int MAX_FETCH_RETRIES = 3;
    int attempt = 0;

    while (attempt < MAX_FETCH_RETRIES) {
        attempt++;
        //printf("[PEER DEBUG] Fetching page %d from admin (attempt %d/%d)\n",
          //     page, attempt, MAX_FETCH_RETRIES);

        int s = socket(AF_INET, SOCK_STREAM, 0);
        if (s < 0) {
            //printf("[PEER DEBUG] Failed to create socket for READ\n");
            return -1;
        }

        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(admin_port);
        inet_pton(AF_INET, admin_ip, &addr.sin_addr);

        if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            //printf("[PEER DEBUG] Failed to connect to admin for READ: %s\n", strerror(errno));
            close(s);
            return -1;
        }

        /* Use READ command (admin will handle owner discovery) */
        char req[64];
        snprintf(req, sizeof(req), "READ %d\n", page);
        //printf("[PEER DEBUG] Sending READ request: %s", req);
        write(s, req, strlen(req));

        /* read header from admin: PAGE <page> <len>\n OR an ERR_* line */
        char hdr[256];
        ssize_t hr = read_line(s, hdr, sizeof(hdr));
        if (hr <= 0) {
           // printf("[PEER DEBUG] No response from admin for READ (hr=%zd)\n", hr);
            close(s);
            /* If connection closed/empty, treat like incomplete header -> retry */
            if (attempt < MAX_FETCH_RETRIES) {
                unsigned int backoff = 100u << (attempt - 1);
                usleep(backoff * 1000);
                continue;
            }
            return -1;
        }
        trimnl(hdr);
       // printf("[PEER DEBUG] Admin response header: %s\n", hdr);

        /* If admin told us it had an incomplete header when contacting owner, retry */
        if (strncmp(hdr, "ERR_INCOMPLETE_HEADER", 21) == 0) {
           // printf("[PEER DEBUG] Admin returned ERR_INCOMPLETE_HEADER\n");
            close(s);
            if (attempt < MAX_FETCH_RETRIES) {
                unsigned int backoff = 100u << (attempt - 1); /* 100ms, 200ms, 400ms */
                //printf("[PEER DEBUG] Retrying after %u ms\n", backoff);
                usleep(backoff * 1000);
                continue;
            } else {
                return -1;
            }
        }

        /* Propagate admin-side errors immediately (no retry) */
        if (strncmp(hdr, "ERR_", 4) == 0) {
          //  printf("[PEER DEBUG] Admin returned error: %s\n", hdr);
            close(s);
            return -1;
        }

        /* Parse PAGE header */
        int p2 = -1, len = 0;
        if (sscanf(hdr, "PAGE %d %d", &p2, &len) != 2) {
           // printf("[PEER DEBUG] Bad response format from admin: '%s'\n", hdr);
            close(s);
            return -1;
        }
        if (p2 != page) {
           // printf("[PEER DEBUG] Admin returned unexpected page id: %d (expected %d)\n", p2, page);
            close(s);
            return -1;
        }
        if (len < 0 || len > PAGE_SIZE) {
            //printf("[PEER DEBUG] Invalid length from admin: %d\n", len);
            close(s);
            return -1;
        }

        /* Use lock when updating local page */
        pthread_mutex_lock(&page_mutex[page]);

        if (len > 0) {
            if (read_nbytes(s, localpages[page].data, (size_t)len) <= 0) {
               // printf("[PEER DEBUG] Failed to read page data from admin (attempt %d)\n", attempt);
                pthread_mutex_unlock(&page_mutex[page]);
                close(s);
                /* On data read failure, we might retry depending on attempts left */
                if (attempt < MAX_FETCH_RETRIES) {
                    unsigned int backoff = 100u << (attempt - 1);
                    usleep(backoff * 1000);
                    continue;
                }
                return -1;
            }
            if (len < PAGE_SIZE) localpages[page].data[len] = 0;
        } else {
            localpages[page].data[0] = 0;
        }

        localpages[page].valid = 1;
        pthread_mutex_unlock(&page_mutex[page]);

        close(s);
       // printf("[PEER DEBUG] Successfully fetched page %d (len=%d)\n", page, len);
        return 0;
    } /* retry loop */

    /* all attempts failed */
    return -1;
}

/* append-safe write: append newline + text, ensure no overflow */
static void append_to_page(int page, const char *text) {
    pthread_mutex_lock(&page_mutex[page]);
    size_t cur = strnlen((char*)localpages[page].data, PAGE_SIZE);
    if (cur == 0) {
        /* empty page: just copy */
        strncpy((char*)localpages[page].data, text, PAGE_SIZE-1);
        localpages[page].data[PAGE_SIZE-1] = 0;
    } else {
        /* append newline + text */
        size_t remaining = PAGE_SIZE - cur - 1;
        if (remaining <= 1) {
            pthread_mutex_unlock(&page_mutex[page]);
            return; /* no space */
        }
        int wrote = snprintf((char*)localpages[page].data + cur, remaining + 1, "\n%s", text);
        if (wrote < 0) {
            pthread_mutex_unlock(&page_mutex[page]);
            return;
        }
    }
    localpages[page].valid = 1;
    pthread_mutex_unlock(&page_mutex[page]);
}

/* edit a specific line (0-based). returns 0 on success, -1 on failure */
static int edit_page_line(int page, int line_index, const char *newtext) {
    pthread_mutex_lock(&page_mutex[page]);

    /* copy data to a temp buffer to split */
    char tmp[PAGE_SIZE];
    strncpy(tmp, (char*)localpages[page].data, PAGE_SIZE-1);
    tmp[PAGE_SIZE-1] = 0;

    /* count lines and create array of pointers */
    char *lines[256];
    int count = 0;
    char *tok = strtok(tmp, "\n");
    while (tok && count < 256) {
        lines[count++] = tok;
        tok = strtok(NULL, "\n");
    }

    if (line_index < 0 || line_index >= count) {
        pthread_mutex_unlock(&page_mutex[page]);
        return -1;
    }

    /* rebuild into localpages[page].data with modification */
    char out[PAGE_SIZE];
    out[0] = 0;
    for (int i = 0; i < count; ++i) {
        if (i == line_index) {
            strncat(out, newtext, PAGE_SIZE - strlen(out) - 1);
        } else {
            strncat(out, lines[i], PAGE_SIZE - strlen(out) - 1);
        }
        if (i < count - 1) strncat(out, "\n", PAGE_SIZE - strlen(out) - 1);
    }

    /* copy back */
    strncpy((char*)localpages[page].data, out, PAGE_SIZE-1);
    localpages[page].data[PAGE_SIZE-1] = 0;
    localpages[page].valid = 1;

    pthread_mutex_unlock(&page_mutex[page]);
    return 0;
}

/* peer server: accept ADMIN or owner messages (TRANSFER, INVALIDATE, PAGE_UPDATE, SEND_PAGE) */
static void *peer_server(void *arg) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        perror("socket");
        return NULL;
    }

    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(my_listen_port);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(lfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        return NULL;
    }

    listen(lfd, BACKLOG);
    printf("[PEER] listening on port %d\n", my_listen_port);
    fflush(stdout);


    while (1) {
        struct sockaddr_in cli;
        socklen_t clilen = sizeof(cli);
        int fd = accept(lfd, (struct sockaddr*)&cli, &clilen);
        if (fd < 0) continue;

        /* read exactly one header line (until '\n') - avoids consuming following payload */
        char header[512];
        ssize_t h = read_line(fd, header, sizeof(header));
        if (h <= 0) {
            close(fd);
            continue;
        }
        trimnl(header);

       // printf("[PEER DEBUG] Received message: %s\n", header);

        if (strncmp(header, "TRANSFER ", 9) == 0) {
            /* Owner receives TRANSFER <page> <new_ip> <new_port> and should push page to new owner */
            int page = -1;
            char newip[64];
            int newport = 0;
            if (sscanf(header + 9, "%d %63s %d", &page, newip, &newport) == 3) {
                printf("[PEER] TRANSFER request: send page %d to %s:%d\n", page, newip, newport);
                if (page >= 0 && page < NUM_PAGES && localpages[page].valid) {
                    /* Wait if currently writing to this page */
                    pthread_mutex_lock(&page_state_mutex[page]);
                    while (page_writing[page]) {
                       // printf("[PEER DEBUG] TRANSFER waiting: page %d is being written\n", page);
                        pthread_cond_wait(&page_state_cond[page], &page_state_mutex[page]);
                    }
                    pthread_mutex_unlock(&page_state_mutex[page]);

                    if (send_page_update_to(newip, newport, page) == 0) {
                        printf("[PEER] PAGE_UPDATE sent to new owner\n");
                        /* notify admin that transfer completed */
                        send_transfer_ack(page);
                    } else {
                        printf("[PEER] PAGE_UPDATE failed\n");
                    }
                } else {
                    printf("[PEER] TRANSFER: page invalid or not present\n");
                }
            }
            close(fd);
            continue;
        }

        if (strncmp(header, "INVALIDATE ", 11) == 0) {
            int page = -1;
            if (sscanf(header + 11, "%d", &page) == 1 && page >= 0 && page < NUM_PAGES) {
                pthread_mutex_lock(&page_mutex[page]);
                localpages[page].valid = 0; // Invalidate cache
                pthread_mutex_unlock(&page_mutex[page]);
                printf("[PEER] Invalidated page %d\n", page);

                // Send acknowledgment back to admin
                dprintf(fd, "INVALIDATE_ACK %d\n", page);
            } else {
                dprintf(fd, "INVALIDATE_BAD\n");
            }
            close(fd);
            continue;
        }

        if (strncmp(header, "PAGE_UPDATE ", 12) == 0) {
            int page = -1, len = 0;
            if (sscanf(header + 12, "%d %d", &page, &len) == 2 && page >=0 && page < NUM_PAGES && len >= 0 && len <= PAGE_SIZE) {
                //printf("[PEER DEBUG] Processing PAGE_UPDATE for page %d, len=%d\n", page, len);

                pthread_mutex_lock(&page_mutex[page]);
                if (len > 0) {
                    ssize_t got = read_nbytes(fd, localpages[page].data, (size_t)len);
                    if (got != len) {
                      //  printf("[PEER DEBUG] Failed to read page data (got=%zd expected=%d)\n", got, len);
                        pthread_mutex_unlock(&page_mutex[page]);
                        close(fd);
                        continue;
                    }
                    if (len < PAGE_SIZE) localpages[page].data[len] = 0;
                } else {
                    localpages[page].data[0] = 0;
                }
                localpages[page].valid = 1;
                pthread_mutex_unlock(&page_mutex[page]);

               // printf("[PEER] Received PAGE_UPDATE page %d (len=%d)\n", page, len);
                /* notify admin that transfer is done */
                send_transfer_ack(page);
            } else {
               // printf("[PEER DEBUG] PAGE_UPDATE invalid header parameters\n");
            }
            close(fd);
            continue;
        }

        if (strncmp(header, "SEND_PAGE ", 10) == 0) {
            int page = -1;
            if (sscanf(header + 10, "%d", &page) == 1 && page >= 0 && page < NUM_PAGES) {
                //printf("[PEER DEBUG] Received SEND_PAGE for page %d (valid=%d)\n", page, localpages[page].valid);

                /* If currently writing to this page, respond BUSY immediately (avoid leaving admin hanging) */
                pthread_mutex_lock(&page_state_mutex[page]);
                int writing = page_writing[page];
                pthread_mutex_unlock(&page_state_mutex[page]);

                if (writing) {
                    dprintf(fd, "BUSY\n");
                   // printf("[PEER DEBUG] Sent BUSY for page %d since it's being written\n", page);
                    close(fd);
                    continue;
                }

                pthread_mutex_lock(&page_mutex[page]);
                int len = localpages[page].valid ? (int)strnlen((char*)localpages[page].data, PAGE_SIZE) : 0;

                /* Build header and send using send_all */
                char response[128];
                int rlen = snprintf(response, sizeof(response), "PAGE %d %d\n", page, len);
                //printf("[PEER DEBUG] Sending header: %s", response);
                if (send_all(fd, response, (size_t)rlen) < 0) {
                   // printf("[PEER DEBUG] Failed to send header to requester\n");
                    pthread_mutex_unlock(&page_mutex[page]);
                    close(fd);
                    continue;
                }

                /* Send data */
                if (len > 0) {
                   // printf("[PEER DEBUG] Sending %d bytes of data\n", len);
                    if (send_all(fd, localpages[page].data, (size_t)len) < 0) {
                       // printf("[PEER DEBUG] Failed to send page data\n");
                        pthread_mutex_unlock(&page_mutex[page]);
                        close(fd);
                        continue;
                    }
                   // printf("[PEER DEBUG] Sent %d/%d bytes for page %d\n", len, len, page);
                }
                pthread_mutex_unlock(&page_mutex[page]);

            } else {
               // printf("[PEER DEBUG] Invalid SEND_PAGE request\n");
                dprintf(fd, "INVALID_PAGE\n");
            }
            close(fd);
            continue;
        }

        /* unknown header */
        printf("[PEER DEBUG] Unknown command: %s\n", header);
        close(fd);
    }
    return NULL;
}

/* interactive CLI (READ, WRITE, EDIT, SHOW, quit) */
static void interactive_cli(void) {
    char line[8192];
    while (1) {
        printf("\nCMD> ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        trimnl(line);
        if (strcasecmp(line, "quit") == 0 || strcasecmp(line, "exit") == 0) break;

        /* commands: READ <page> | WRITE <page> | EDIT <page> <line> <text> | SHOW <page> */
        char cmd[16];
        int page = -1;
        if (sscanf(line, "%15s %d", cmd, &page) >= 1) {
            if (strcasecmp(cmd, "READ") == 0) {
                if (page < 0 || page >= NUM_PAGES) {
                    printf("Invalid page index (0..%d)\n", NUM_PAGES-1);
                    continue;
                }

                pthread_mutex_lock(&page_mutex[page]);
                if (localpages[page].valid) {
                    printf("[LOCAL CACHE] page %d:\n%s\n", page, (char*)localpages[page].data);
                    pthread_mutex_unlock(&page_mutex[page]);
                } else {
                    pthread_mutex_unlock(&page_mutex[page]);
                    printf("[CACHE MISS] fetching page %d from admin/owner...\n", page);
                    if (fetch_page_from_admin(page) == 0) {
                        pthread_mutex_lock(&page_mutex[page]);
                        printf("[FETCHED] page %d:\n%s\n", page, (char*)localpages[page].data);
                        pthread_mutex_unlock(&page_mutex[page]);
                    } else {
                        printf("Failed to fetch page %d\n", page);
                    }
                }
            } else if (strcasecmp(cmd, "WRITE") == 0) {
                if (page < 0 || page >= NUM_PAGES) {
                    printf("Invalid page index\n");
                    continue;
                }
                printf("Requesting write permission for page %d...\n", page);
                int ok = request_write_permission(page);
                if (ok == 1) {
                    /* Mark that we're writing to this page (so SEND_PAGE/TRANSFER will wait) */
                    pthread_mutex_lock(&page_state_mutex[page]);
                    page_writing[page] = 1;
                    pthread_mutex_unlock(&page_state_mutex[page]);

                    printf("Approved. Enter text to append (one line):\n> ");
                    char data[PAGE_SIZE];
                    if (!fgets(data, sizeof(data), stdin)) data[0]=0;
                    trimnl(data);
                    if (strlen(data) == 0) {
                        printf("No text entered, skipping.\n");
                        /* Clear writing flag and signal in case anyone is waiting */
                        pthread_mutex_lock(&page_state_mutex[page]);
                        page_writing[page] = 0;
                        pthread_cond_broadcast(&page_state_cond[page]);
                        pthread_mutex_unlock(&page_state_mutex[page]);
                        continue;
                    }

                    /* append locally with lock */
                    append_to_page(page, data);

                    printf("[LOCAL] page %d updated (appended)\n", page);

                    /* Notify admin we now own this page */
                    notify_admin_page_owned(page);

                    /* Finished writing: clear flag and wake waiters */
                    pthread_mutex_lock(&page_state_mutex[page]);
                    page_writing[page] = 0;
                    pthread_cond_broadcast(&page_state_cond[page]);
                    pthread_mutex_unlock(&page_state_mutex[page]);

                } else if (ok == 0) {
                    printf("Write request denied by admin.\n");
                } else {
                    printf("Error requesting write permission.\n");
                }
            } else if (strcasecmp(cmd, "EDIT") == 0) {
                /* parse: EDIT <page> <line_index> <new text...> */
                int lineidx = -1;
                char *p = strstr(line, " ");
                if (!p) {
                    printf("Bad EDIT format\n");
                    continue;
                }
                /* skip cmd */
                char *rest = p + 1;
                if (sscanf(rest, "%d %d", &page, &lineidx) >= 2) {
                    /* find the new text start position */
                    /* find third space */
                    char *third = rest;
                    int spaces = 0;
                    while (*third && spaces < 2) {
                        if (*third == ' ') spaces++;
                        third++;
                    }
                    if (!*third) {
                        printf("No replacement text provided\n");
                        continue;
                    }
                    trimnl(third);
                    if (page < 0 || page >= NUM_PAGES) {
                        printf("Invalid page\n");
                        continue;
                    }
                    /* ensure we have latest copy */
                    pthread_mutex_lock(&page_mutex[page]);
                    int valid = localpages[page].valid;
                    pthread_mutex_unlock(&page_mutex[page]);

                    if (!valid) {
                        printf("[CACHE MISS] fetching page %d before edit...\n", page);
                        if (fetch_page_from_admin(page) != 0) {
                            printf("Failed to fetch page\n");
                            continue;
                        }
                    }
                    if (edit_page_line(page, lineidx, third) == 0) {
                        printf("[EDITED] page %d line %d updated\n", page, lineidx);
                    } else {
                        printf("Edit failed: invalid line index\n");
                    }
                } else {
                    printf("EDIT usage: EDIT <page> <line_index> <new text>\n");
                }
            } else if (strcasecmp(cmd, "SHOW") == 0) {
                if (page < 0 || page >= NUM_PAGES) {
                    printf("Invalid page\n");
                    continue;
                }

                pthread_mutex_lock(&page_mutex[page]);
                if (!localpages[page].valid) {
                    pthread_mutex_unlock(&page_mutex[page]);
                    printf("[CACHE MISS] fetching page %d...\n", page);
                    if (fetch_page_from_admin(page) != 0) {
                        printf("Failed to fetch\n");
                        continue;
                    }
                    pthread_mutex_lock(&page_mutex[page]);
                }
                printf("===== page %d =====\n%s\n=================\n", page, (char*)localpages[page].data);
                pthread_mutex_unlock(&page_mutex[page]);
            } else {
                printf("Unknown command. Use READ/WRITE/EDIT/SHOW/quit\n");
            }
        }
    }
}

/* main */
int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "Usage: %s <admin_ip> <admin_port> <my_listen_port> <username> <password>\n", argv[0]);
        exit(1);
    }
    strncpy(admin_ip, argv[1], sizeof(admin_ip)-1);
    admin_port = atoi(argv[2]);
    my_listen_port = atoi(argv[3]);
    strncpy(username_g, argv[4], sizeof(username_g)-1);
    strncpy(password_g, argv[5], sizeof(password_g)-1);

    // Initialize page mutexes and page state objects
    for (int i = 0; i < NUM_PAGES; i++) {
        pthread_mutex_init(&page_mutex[i], NULL);
        localpages[i].valid = 0;

        pthread_mutex_init(&page_state_mutex[i], NULL);
        pthread_cond_init(&page_state_cond[i], NULL);
        page_writing[i] = 0;
    }

    if (do_auth() != 0) {
        fprintf(stderr, "Auth failed\n");
        exit(1);
    }
    if (do_register() != 0) {
        fprintf(stderr, "Register failed\n");
        exit(1);
    }

    pthread_t ts;
    pthread_create(&ts, NULL, peer_server, NULL);

    printf("[PEER] ready. Enter commands (READ/WRITE/EDIT/SHOW/quit)\n");
    interactive_cli();

    printf("[PEER] exiting\n");

    // Cleanup mutexes and conds
    for (int i = 0; i < NUM_PAGES; i++) {
        pthread_mutex_destroy(&page_mutex[i]);
        pthread_mutex_destroy(&page_state_mutex[i]);
        pthread_cond_destroy(&page_state_cond[i]);
    }

    return 0;
}
