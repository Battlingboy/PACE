/* SQLite P3 control. SQL owns selection/order. Hash each row's raw bytes while
 * its cursor is positioned there, then return only IDs, intervals and SHA-256.
 * Build on Linux:
 * gcc -O3 -std=c11 -fPIC -shared experiments/sql_digest.c -Wl,-l:libsqlite3.so.0 -Wl,-l:libcrypto.so.3 -o experiments/sql_digest.so
 * Public ABI declarations below allow building against the runtime DSOs. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef long long sqlite3_int64;
extern int sqlite3_open_v2(const char *,sqlite3 **,int,const char *);
extern int sqlite3_close_v2(sqlite3 *);
extern int sqlite3_db_readonly(sqlite3 *,const char *);
extern int sqlite3_prepare_v2(sqlite3 *,const char *,int,sqlite3_stmt **,const char **);
extern int sqlite3_exec(sqlite3 *,const char *,int (*)(void *,int,char **,char **),void *,char **);
extern int sqlite3_finalize(sqlite3_stmt *);
extern int sqlite3_reset(sqlite3_stmt *);
extern int sqlite3_bind_int64(sqlite3_stmt *,int,sqlite3_int64);
extern int sqlite3_step(sqlite3_stmt *);
extern int sqlite3_column_type(sqlite3_stmt *,int);
extern int sqlite3_column_count(sqlite3_stmt *);
extern int sqlite3_bind_parameter_count(sqlite3_stmt *);
extern sqlite3_int64 sqlite3_column_int64(sqlite3_stmt *,int);
extern int sqlite3_column_bytes(sqlite3_stmt *,int);
extern const void *sqlite3_column_blob(sqlite3_stmt *,int);
extern const char *sqlite3_errmsg(sqlite3 *);
extern const char *sqlite3_libversion(void);

typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;
extern EVP_MD_CTX *EVP_MD_CTX_new(void);
extern void EVP_MD_CTX_free(EVP_MD_CTX *);
extern const EVP_MD *EVP_sha256(void);
extern int EVP_DigestInit_ex(EVP_MD_CTX *,const EVP_MD *,void *);
extern int EVP_DigestUpdate(EVP_MD_CTX *,const void *,size_t);
extern int EVP_DigestFinal_ex(EVP_MD_CTX *,unsigned char *,unsigned int *);

enum { ROW=100, DONE=101, INTEGER=1, BLOB=4, SQL_NULL=5 };
enum { READONLY=1, URI=0x40, NOMUTEX=0x8000 };
typedef struct {
    sqlite3 *db;
    sqlite3_stmt *query, *probe;
    EVP_MD_CTX *md;
    const EVP_MD *sha;
    int64_t *logs, *edges;
    size_t log_cap, edge_cap;
    char error[320];
} Reader;
typedef struct {
    int64_t *logs, *edges;
    size_t nlogs,nedges;
    uint64_t raw_bytes;
    unsigned char sha[32];
    int guard_hit;
} Answer;

const char *sqld_version(void) { return sqlite3_libversion(); }
const char *sqld_error(Reader *r) { return r->error; }
void sqld_close(Reader *r) {
    if (!r) return;
    sqlite3_finalize(r->probe);
    sqlite3_finalize(r->query);
    sqlite3_close_v2(r->db);
    EVP_MD_CTX_free(r->md);
    free(r->logs); free(r->edges); free(r);
}
static int pragma_equals(sqlite3 *db,const char *sql,int value) {
    sqlite3_stmt *st=NULL;
    int ok=sqlite3_prepare_v2(db,sql,-1,&st,NULL)==0 && sqlite3_step(st)==ROW
           && sqlite3_column_int64(st,0)==value;
    sqlite3_finalize(st);
    return ok;
}
Reader *sqld_open(const char *uri,const char *query,const char *probe,char *error,size_t capacity) {
    Reader *r=calloc(1,sizeof(*r));
    const char *failure="cannot allocate SQLite reader";
    if (!r) goto reject;
    if (sqlite3_open_v2(uri,&r->db,READONLY|URI|NOMUTEX,NULL)!=0) goto sqlite_failure;
    if (sqlite3_exec(r->db,"PRAGMA cache_size=-65536; PRAGMA mmap_size=0; PRAGMA temp_store=MEMORY",
                     NULL,NULL,NULL)!=0) goto sqlite_failure;
    if (sqlite3_db_readonly(r->db,"main")!=1 || !pragma_equals(r->db,"PRAGMA cache_size",-65536)
            || !pragma_equals(r->db,"PRAGMA mmap_size",0) || !pragma_equals(r->db,"PRAGMA temp_store",2)) {
        failure="SQLite pager or read-only configuration mismatch"; goto reject;
    }
    if (sqlite3_prepare_v2(r->db,query,-1,&r->query,NULL)!=0) goto sqlite_failure;
    if (probe && sqlite3_prepare_v2(r->db,probe,-1,&r->probe,NULL)!=0) goto sqlite_failure;
    if (sqlite3_column_count(r->query)!=5 || sqlite3_bind_parameter_count(r->query)!=1
            || (r->probe && (sqlite3_column_count(r->probe)!=1 || sqlite3_bind_parameter_count(r->probe)!=1))) {
        failure="unexpected P3 SQL signature"; goto reject;
    }
    r->md=EVP_MD_CTX_new(); r->sha=EVP_sha256();
    if (!r->md || !r->sha) { failure="cannot initialize OpenSSL SHA-256"; goto reject; }
    return r;
sqlite_failure:
    failure=r->db?sqlite3_errmsg(r->db):"cannot open SQLite database";
reject:
    snprintf(error,capacity,"%s",failure);
    sqld_close(r);
    return NULL;
}
static int fail(Reader *r,const char *message) {
    snprintf(r->error,sizeof(r->error),"%s",message);
    return -1;
}
static int append(Reader *r,int64_t **rows,size_t *capacity,size_t *count,
                  const int64_t *item,size_t width) {
    if (*count==*capacity) {
        size_t limit=SIZE_MAX/(width*sizeof(int64_t));
        if (*capacity>limit/2) return fail(r,"metadata exceeds addressable memory");
        size_t next=*capacity?2*(*capacity):32;
        int64_t *data=realloc(*rows,next*width*sizeof(int64_t));
        if (!data) return fail(r,"cannot allocate metadata");
        *rows=data; *capacity=next;
    }
    memcpy(*rows+(*count)*width,item,width*sizeof(int64_t));
    (*count)++;
    return 0;
}
static int frame(Reader *r,Answer *a,sqlite3_stmt *st,int column,int64_t id) {
    if (sqlite3_column_type(st,column)!=BLOB) return fail(r,"invalid raw payload");
    const void *raw=sqlite3_column_blob(st,column);
    int size=sqlite3_column_bytes(st,column);
    if (size<0 || (size && !raw)) return fail(r,"SQLite payload read failed");
    unsigned char prefix[12];
    uint64_t bits=(uint64_t)id;
    for (int i=0;i<8;i++) prefix[i]=(unsigned char)(bits>>(8*i));
    for (int i=0;i<4;i++) prefix[8+i]=(unsigned char)((uint32_t)size>>(8*i));
    if (!EVP_DigestUpdate(r->md,prefix,sizeof(prefix)) ||
            (size && !EVP_DigestUpdate(r->md,raw,(size_t)size))) return fail(r,"SHA-256 update failed");
    a->raw_bytes+=(uint64_t)size;
    return 0;
}
static int execute(Reader *r,int64_t aid,Answer *a) {
    if (!EVP_DigestInit_ex(r->md,r->sha,NULL)) return fail(r,"SHA-256 initialization failed");
    if (r->probe) {
        if (sqlite3_bind_int64(r->probe,1,aid)!=0) return fail(r,sqlite3_errmsg(r->db));
        int step=sqlite3_step(r->probe);
        if (step==ROW) {
            if (frame(r,a,r->probe,0,aid)) return -1;
            a->guard_hit=1;
        } else if (step!=DONE) return fail(r,sqlite3_errmsg(r->db));
    }
    if (!a->guard_hit) {
        sqlite3_stmt *q=r->query;
        if (sqlite3_bind_int64(q,1,aid)!=0) return fail(r,sqlite3_errmsg(r->db));
        int step,seen=0,root=0;
        int64_t previous=0;
        while ((step=sqlite3_step(q))==ROW) {
            int64_t id=sqlite3_column_int64(q,0);
            if (sqlite3_column_type(q,0)!=INTEGER || (seen && id<=previous))
                return fail(r,"P3 record IDs are not unique and ordered");
            seen=1; previous=id;
            if (frame(r,a,q,4,id)) return -1;
            if (sqlite3_column_type(q,1)==SQL_NULL) {
                if (id==aid) root=1;
                else if (append(r,&r->logs,&r->log_cap,&a->nlogs,&id,1)) return -1;
            } else {
                int64_t edge[4]={id,sqlite3_column_int64(q,1),sqlite3_column_int64(q,2),sqlite3_column_int64(q,3)};
                if (sqlite3_column_type(q,1)!=INTEGER || sqlite3_column_type(q,2)!=INTEGER ||
                        sqlite3_column_type(q,3)!=INTEGER) return fail(r,"invalid P3 parent or tight interval");
                if (append(r,&r->edges,&r->edge_cap,&a->nedges,edge,4)) return -1;
            }
        }
        if (step!=DONE) return fail(r,sqlite3_errmsg(r->db));
        if (!root) return 1;
    }
    unsigned int length=0;
    if (!EVP_DigestFinal_ex(r->md,a->sha,&length) || length!=32) return fail(r,"SHA-256 finalization failed");
    a->logs=r->logs; a->edges=r->edges;
    return 0;
}
int sqld_query(Reader *r,int64_t aid,Answer *a) {
    memset(a,0,sizeof(*a));
    int status=execute(r,aid,a);
    if (r->probe) sqlite3_reset(r->probe);
    sqlite3_reset(r->query);
    return status;
}
