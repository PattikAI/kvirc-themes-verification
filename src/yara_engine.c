#include "kvscanner.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *xstrdup(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

static char *xstrndup(const char *s, size_t n) {
    char *p = malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

typedef struct {
    char *name;
    int type;
    uint8_t *data;
    size_t data_len;
    void *prog;
    int count;
    long first_off;
} kv_str_t;

typedef struct Node Node;
struct Node {
    int type;
    int cmp;
    int arg;
    long at;
    double val;
    int str_idx;
    Node *left, *right;
};

typedef struct {
    char *name;
    char *desc;
    int sev;
    unsigned applies;
    kv_str_t *strs;
    int nstr;
    Node *cond;
} kv_rule_t;

static kv_rule_t *rules;
static int nrules;

#define KV_MAX_SCAN_SIZE (1024 * 1024)

typedef enum { RE_CHAR, RE_ANY, RE_CLASS, RE_SPLIT, RE_JMP, RE_MATCH } re_op_t;

typedef struct { re_op_t op; int x, y; } re_insn_t;

typedef struct { int neg; int n; int *lo; int *hi; } re_class_t;

typedef struct {
    re_insn_t *code;
    int ncode, capcode;
    re_class_t *classes;
    int nclass;
    int anchored_start;
    int anchored_end;
} re_prog_t;

typedef struct { int *items; int n, cap; } intlist;

typedef struct { char *s; re_prog_t *p; } re_cx_t;

static void re_emit(re_prog_t *p, re_op_t op, int x, int y) {
    if (p->ncode == p->capcode) {
        p->capcode = p->capcode ? p->capcode * 2 : 32;
        p->code = realloc(p->code, p->capcode * sizeof(re_insn_t));
    }
    p->code[p->ncode].op = op;
    p->code[p->ncode].x = x;
    p->code[p->ncode].y = y;
    p->ncode++;
}

static int re_class_new(re_prog_t *p, int neg) {
    int i = p->nclass++;
    p->classes = realloc(p->classes, p->nclass * sizeof(re_class_t));
    p->classes[i].neg = neg;
    p->classes[i].n = 0;
    p->classes[i].lo = NULL;
    p->classes[i].hi = NULL;
    return i;
}

static void re_class_add(re_prog_t *p, int ci, int lo, int hi) {
    re_class_t *cl = &p->classes[ci];
    cl->lo = realloc(cl->lo, (cl->n + 1) * sizeof(int));
    cl->hi = realloc(cl->hi, (cl->n + 1) * sizeof(int));
    cl->lo[cl->n] = lo;
    cl->hi[cl->n] = hi;
    cl->n++;
}

static void intlist_add(intlist *l, int v) {
    if (l->n == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 16;
        l->items = realloc(l->items, l->cap * sizeof(int));
    }
    l->items[l->n++] = v;
}

static void intlist_patch(intlist *l, re_prog_t *p, int target) {
    for (int i = 0; i < l->n; i++) {
        int packed = l->items[i];
        if (packed & 1) p->code[packed >> 1].y = target;
        else p->code[packed >> 1].x = target;
    }
}

static void intlist_free(intlist *l) {
    free(l->items);
    l->items = NULL;
    l->n = l->cap = 0;
}

static int re_read_char(char **sp) {
    char *s = *sp;
    int c = (unsigned char)*s;
    if (c == '\\') {
        s++;
        switch (*s) {
        case 'd': *sp = s + 1; return -1;
        case 'w': *sp = s + 1; return -2;
        case 's': *sp = s + 1; return -3;
        default: *sp = s + 1; return (unsigned char)*s;
        }
    }
    *sp = s + 1;
    return c;
}

static void re_atom(re_cx_t *c);

static int re_has_alt(const char *s) {
    int depth = 0, cls = 0;
    char prev = 0;
    for (; *s; s++) {
        char ch = *s;
        if (cls) { if (ch == ']' && prev != '\\') cls = 0; prev = ch; continue; }
        if (ch == '[') { cls = 1; prev = ch; continue; }
        if (ch == '(') depth++;
        else if (ch == ')') { if (depth) depth--; }
        else if (ch == '|' && depth == 0) return 1;
        prev = ch;
    }
    return 0;
}

static void re_alt(re_cx_t *c, intlist *ends, intlist *jmps);

static void re_concat(re_cx_t *c, intlist *exits) {
    for (;;) {
        int atom_start = c->p->ncode;
        char *ts = c->s;
        re_atom(c);
        char *te = c->s;
        int atom_end = c->p->ncode;
        for (;;) {
            char q = *c->s;
            if (q == '*') {
                c->s++;
                int si = c->p->ncode;
                re_emit(c->p, RE_SPLIT, atom_start, 0);
                intlist_add(exits, (si << 1) | 1);
                re_emit(c->p, RE_JMP, si, 0);
                continue;
            }
            if (q == '+') {
                c->s++;
                int si = c->p->ncode;
                re_emit(c->p, RE_SPLIT, atom_start, 0);
                intlist_add(exits, (si << 1) | 1);
                continue;
            }
            if (q == '?') {
                c->s++;
                int si = c->p->ncode;
                re_emit(c->p, RE_SPLIT, -1, atom_start);
                intlist_add(exits, (si << 1) | 0);
                continue;
            }
            if (q == '{') {
                long n = 0, m = -1;
                c->s++;
                while (isdigit((unsigned char)*c->s)) { n = n * 10 + (*c->s - '0'); c->s++; }
                if (*c->s == ',') {
                    c->s++;
                    m = 0;
                    while (isdigit((unsigned char)*c->s)) { m = m * 10 + (*c->s - '0'); c->s++; }
                }
                if (*c->s == '}') c->s++;
                char *after_quant = c->s;
                for (long k = 1; k < n; k++) {
                    intlist_patch(exits, c->p, c->p->ncode);
                    exits->n = 0;
                    c->s = ts; re_atom(c); c->s = te;
                }
                c->s = after_quant;
                if (m < 0) {
                    int si = c->p->ncode;
                    re_emit(c->p, RE_SPLIT, c->p->ncode, 0);
                    intlist_add(exits, (si << 1) | 1);
                    re_emit(c->p, RE_JMP, si, 0);
                } else {
                    int last_start = c->p->ncode - (atom_end - atom_start);
                    for (long k = n; k < m; k++) {
                        intlist_patch(exits, c->p, c->p->ncode);
                        exits->n = 0;
                        int si = c->p->ncode;
                        re_emit(c->p, RE_SPLIT, -1, last_start);
                        intlist_add(exits, (si << 1) | 0);
                        c->s = ts; re_atom(c); c->s = te;
                        last_start = c->p->ncode - (atom_end - atom_start);
                    }
                    c->s = after_quant;
                }
                continue;
            }
            break;
        }
        if (*c->s == '|' || *c->s == ')' || !*c->s) break;
        intlist_patch(exits, c->p, c->p->ncode);
        exits->n = 0;
    }
}

static void re_alt(re_cx_t *c, intlist *ends, intlist *jmps) {
    int have_split = re_has_alt(c->s);
    int open_y = -1;
    if (have_split) {
        open_y = c->p->ncode;
        re_emit(c->p, RE_SPLIT, c->p->ncode + 1, 0);
    }
    for (;;) {
        intlist frag = { 0 };
        re_concat(c, &frag);
        for (int i = 0; i < frag.n; i++) intlist_add(ends, frag.items[i]);
        intlist_free(&frag);
        if (*c->s != '|') break;
        c->s++;
        int j = c->p->ncode;
        re_emit(c->p, RE_JMP, 0, 0);
        intlist_add(jmps, (j << 1) | 0);
        int si = c->p->ncode;
        re_emit(c->p, RE_SPLIT, c->p->ncode + 1, 0);
        c->p->code[open_y].y = si;
        open_y = si;
    }
    int end = c->p->ncode;
    if (have_split) c->p->code[open_y].y = end;
    intlist_patch(ends, c->p, end);
    intlist_patch(jmps, c->p, end);
}

static void re_atom(re_cx_t *c) {
    const char *s = c->s;
    int c0 = (unsigned char)*s;
    if (c0 == '(') {
        c->s++;
        intlist ends = { 0 }, jmps = { 0 };
        re_alt(c, &ends, &jmps);
        intlist_free(&ends);
        intlist_free(&jmps);
        if (*c->s == ')') c->s++;
    } else if (c0 == '.') {
        c->s++;
        re_emit(c->p, RE_ANY, 0, 0);
    } else if (c0 == '[') {
        int neg = 0;
        c->s++;
        if (*c->s == '^') { neg = 1; c->s++; }
        int ci = re_class_new(c->p, neg);
        while (*c->s && *c->s != ']') {
            int lo = re_read_char(&c->s);
            int hi = lo;
            if (*c->s == '-' && c->s[1] != ']') { c->s++; hi = re_read_char(&c->s); }
            re_class_add(c->p, ci, lo, hi);
        }
        if (*c->s == ']') c->s++;
        re_emit(c->p, RE_CLASS, ci, 0);
    } else if (c0 == '\\') {
        int v = re_read_char(&c->s);
        if (v == -1) {
            int ci = re_class_new(c->p, 0);
            re_class_add(c->p, ci, '0', '9');
            re_emit(c->p, RE_CLASS, ci, 0);
        } else if (v == -2) {
            int ci = re_class_new(c->p, 0);
            re_class_add(c->p, ci, 'a', 'z');
            re_class_add(c->p, ci, 'A', 'Z');
            re_class_add(c->p, ci, '0', '9');
            re_class_add(c->p, ci, '_', '_');
            re_emit(c->p, RE_CLASS, ci, 0);
        } else if (v == -3) {
            int ci = re_class_new(c->p, 0);
            re_class_add(c->p, ci, '\t', '\t');
            re_class_add(c->p, ci, '\n', '\n');
            re_class_add(c->p, ci, '\r', '\r');
            re_class_add(c->p, ci, '\f', '\f');
            re_class_add(c->p, ci, '\v', '\v');
            re_class_add(c->p, ci, ' ', ' ');
            re_emit(c->p, RE_CLASS, ci, 0);
        } else {
            re_emit(c->p, RE_CHAR, v, 0);
        }
    } else {
        c->s++;
        re_emit(c->p, RE_CHAR, c0, 0);
    }
}

static re_prog_t *re_compile(const char *pat) {
    char *buf = xstrdup(pat);
    re_prog_t *p = calloc(1, sizeof(re_prog_t));
    re_cx_t c;
    c.s = buf;
    c.p = p;
    if (*c.s == '^') { p->anchored_start = 1; c.s++; }
    size_t n = strlen(c.s);
    if (n && c.s[n - 1] == '$') { p->anchored_end = 1; c.s[n - 1] = '\0'; }
    intlist ends = { 0 }, jmps = { 0 };
    re_alt(&c, &ends, &jmps);
    re_emit(p, RE_MATCH, 0, 0);
    intlist_free(&ends);
    intlist_free(&jmps);
    free(buf);
    return p;
}

static int re_class_match(re_prog_t *p, int ci, int ch) {
    re_class_t *cl = &p->classes[ci];
    int hit = 0;
    for (int i = 0; i < cl->n; i++) {
        if (ch >= cl->lo[i] && ch <= cl->hi[i]) { hit = 1; break; }
    }
    return cl->neg ? !hit : hit;
}

static void re_add_thread(int *list, int *n, char *vis, re_prog_t *p, int pc) {
    for (;;) {
        if (vis[pc]) return;
        vis[pc] = 1;
        re_insn_t *ins = &p->code[pc];
        if (ins->op == RE_SPLIT) {
            re_add_thread(list, n, vis, p, ins->x);
            pc = ins->y;
            continue;
        }
        if (ins->op == RE_JMP) { pc = ins->x; continue; }
        list[(*n)++] = pc;
        return;
    }
}

static int re_exec_at(re_prog_t *p, const uint8_t *data, size_t len, size_t pos) {
    int ncode = p->ncode;
    char *vis = calloc(ncode ? ncode : 1, 1);
    int *cur = malloc((ncode + 2) * sizeof(int));
    int *nxt = malloc((ncode + 2) * sizeof(int));
    int nc = 0, nn = 0, res = 0;
    re_add_thread(cur, &nc, vis, p, 0);
    for (size_t i = pos; i <= len && !res; i++) {
        nn = 0;
        for (int t = 0; t < nc; t++) {
            re_insn_t *ins = &p->code[cur[t]];
            if (ins->op == RE_MATCH) {
                if (!ins->y || i == len) { res = 1; break; }
                continue;
            }
            if (i == len) continue;
            int ch = data[i];
            int ok = 0;
            if (ins->op == RE_CHAR) ok = (ch == ins->x);
            else if (ins->op == RE_ANY) ok = 1;
            else if (ins->op == RE_CLASS) ok = re_class_match(p, ins->x, ch);
            if (ok) {
                memset(vis, 0, ncode);
                re_add_thread(nxt, &nn, vis, p, cur[t] + 1);
            }
        }
        nc = nn;
        int *tmp = cur; cur = nxt; nxt = tmp;
        if (nc == 0) break;
    }
    free(vis);
    free(cur);
    free(nxt);
    return res;
}

static void kv_str_match(kv_str_t *s, const uint8_t *data, size_t len) {
    s->count = 0;
    s->first_off = -1;
    if (s->type == 2) {
        re_prog_t *p = s->prog;
        for (size_t i = 0; i <= len; i++) {
            if (p->anchored_start && i != 0) break;
            if (re_exec_at(p, data, len, i)) {
                s->count++;
                if (s->first_off < 0) s->first_off = (long)i;
            }
        }
        return;
    }
    if (s->data_len == 0 || s->data_len > len) return;
    for (size_t i = 0; i + s->data_len <= len; i++) {
        if (!memcmp(data + i, s->data, s->data_len)) {
            s->count++;
            if (s->first_off < 0) s->first_off = (long)i;
        }
    }
}

typedef struct {
    const uint8_t *data;
    size_t len;
    double entropy;
    kv_str_t *strs;
    int nstr;
} kv_ctx_t;

static int kv_cmp(double a, int op, double b) {
    switch (op) {
    case '=': return a == b;
    case '!': return a != b;
    case '<': return a < b;
    case '>': return a > b;
    case 'l': return a <= b;
    case 'g': return a >= b;
    }
    return 0;
}

static int kv_eval(Node *n, kv_ctx_t *ctx) {
    if (!n) return 0;
    switch (n->type) {
    case 0: return kv_eval(n->left, ctx) && kv_eval(n->right, ctx);
    case 1: return kv_eval(n->left, ctx) || kv_eval(n->right, ctx);
    case 2: return !kv_eval(n->left, ctx);
    case 3: {
        kv_str_t *s = &ctx->strs[n->str_idx];
        int m = s->count > 0;
        return m && (n->at < 0 || s->first_off == n->at);
    }
    case 4:
        for (int i = 0; i < ctx->nstr; i++)
            if (ctx->strs[i].count > 0) return 1;
        return 0;
    case 5:
        for (int i = 0; i < ctx->nstr; i++)
            if (ctx->strs[i].count == 0) return 0;
        return ctx->nstr > 0;
    case 6: {
        int m = 0;
        for (int i = 0; i < ctx->nstr; i++) m += ctx->strs[i].count > 0;
        return m >= n->arg;
    }
    case 7: {
        long t = 0;
        for (int i = 0; i < ctx->nstr; i++) t += ctx->strs[i].count;
        return t >= n->arg;
    }
    case 8: return kv_cmp((double)ctx->len, n->cmp, n->val);
    case 9: return kv_cmp(ctx->entropy, n->cmp, n->val);
    }
    return 0;
}

typedef struct { int t; char *name; long num; double dval; int op; } tok_t;
typedef struct {
    const char *cur, *end;
    tok_t peek;
    int have_peek;
} cx_t;

enum { TOK_EOF, TOK_AND, TOK_OR, TOK_NOT, TOK_LP, TOK_RP,
       TOK_REF, TOK_NUM, TOK_ID, TOK_CMP };

static void cx_next_raw(cx_t *cx, tok_t *t) {
    while (cx->cur < cx->end && isspace((unsigned char)*cx->cur)) cx->cur++;
    t->name = NULL;
    t->num = 0;
    t->dval = 0;
    t->op = 0;
    if (cx->cur >= cx->end) { t->t = TOK_EOF; return; }
    char ch = *cx->cur;
    if (ch == '(') { cx->cur++; t->t = TOK_LP; return; }
    if (ch == ')') { cx->cur++; t->t = TOK_RP; return; }
    if (ch == '$') {
        cx->cur++;
        const char *s = cx->cur;
        while (cx->cur < cx->end && (isalnum((unsigned char)*cx->cur) || *cx->cur == '_')) cx->cur++;
        t->t = TOK_REF;
        t->name = xstrndup(s, cx->cur - s);
        return;
    }
    if (isdigit((unsigned char)ch)) {
        char *ep;
        double v = strtod(cx->cur, &ep);
        cx->cur = ep;
        t->t = TOK_NUM;
        t->num = (long)v;
        t->dval = v;
        return;
    }
    if (isalpha((unsigned char)ch) || ch == '_') {
        const char *s = cx->cur;
        while (cx->cur < cx->end && (isalnum((unsigned char)*cx->cur) || *cx->cur == '_')) cx->cur++;
        t->t = TOK_ID;
        t->name = xstrndup(s, cx->cur - s);
        return;
    }
    if (ch == '=' && cx->cur + 1 < cx->end && cx->cur[1] == '=') { cx->cur += 2; t->t = TOK_CMP; t->op = '='; return; }
    if (ch == '!' && cx->cur + 1 < cx->end && cx->cur[1] == '=') { cx->cur += 2; t->t = TOK_CMP; t->op = '!'; return; }
    if (ch == '<' && cx->cur + 1 < cx->end && cx->cur[1] == '=') { cx->cur += 2; t->t = TOK_CMP; t->op = 'l'; return; }
    if (ch == '>' && cx->cur + 1 < cx->end && cx->cur[1] == '=') { cx->cur += 2; t->t = TOK_CMP; t->op = 'g'; return; }
    if (ch == '<' || ch == '>') { cx->cur++; t->t = TOK_CMP; t->op = ch; return; }
    cx->cur++;
    t->t = TOK_EOF;
}

static void cx_advance(cx_t *cx, tok_t *t) {
    if (cx->have_peek) { *t = cx->peek; cx->have_peek = 0; return; }
    cx_next_raw(cx, t);
}

static void cx_peek(cx_t *cx, tok_t *t) {
    if (!cx->have_peek) { cx_next_raw(cx, &cx->peek); cx->have_peek = 1; }
    *t = cx->peek;
}

static Node *node_new(int type) {
    Node *n = calloc(1, sizeof(Node));
    n->type = type;
    n->at = -1;
    n->cmp = '=';
    return n;
}

static Node *parse_cond(cx_t *cx, kv_rule_t *r);
static Node *parse_and(cx_t *cx, kv_rule_t *r);
static Node *parse_not(cx_t *cx, kv_rule_t *r);
static Node *parse_primary(cx_t *cx, kv_rule_t *r);

static Node *parse_not(cx_t *cx, kv_rule_t *r) {
    tok_t t;
    cx_peek(cx, &t);
    if (t.t == TOK_NOT) {
        cx_advance(cx, &t);
        Node *n = node_new(2);
        n->left = parse_not(cx, r);
        return n;
    }
    return parse_primary(cx, r);
}

static Node *parse_and(cx_t *cx, kv_rule_t *r) {
    Node *l = parse_not(cx, r);
    for (;;) {
        tok_t t;
        cx_peek(cx, &t);
        if (t.t != TOK_AND) break;
        cx_advance(cx, &t);
        Node *rr = parse_not(cx, r);
        Node *n = node_new(0);
        n->left = l;
        n->right = rr;
        l = n;
    }
    return l;
}

static Node *parse_cond(cx_t *cx, kv_rule_t *r) {
    Node *l = parse_and(cx, r);
    for (;;) {
        tok_t t;
        cx_peek(cx, &t);
        if (t.t != TOK_OR) break;
        cx_advance(cx, &t);
        Node *rr = parse_and(cx, r);
        Node *n = node_new(1);
        n->left = l;
        n->right = rr;
        l = n;
    }
    return l;
}

static Node *parse_primary(cx_t *cx, kv_rule_t *r) {
    tok_t t;
    cx_advance(cx, &t);
    if (t.t == TOK_LP) {
        Node *n = parse_cond(cx, r);
        cx_advance(cx, &t);
        return n;
    }
    if (t.t == TOK_REF) {
        int idx = -1;
        for (int i = 0; i < r->nstr; i++)
            if (!strcmp(r->strs[i].name, t.name)) { idx = i; break; }
        free(t.name);
        if (idx < 0) return NULL;
        Node *n = node_new(3);
        n->str_idx = idx;
        n->at = -1;
        cx_advance(cx, &t);
        if (t.t == TOK_ID && !strcmp(t.name, "at")) {
            free(t.name);
            cx_advance(cx, &t);
            if (t.t != TOK_NUM) return NULL;
            n->at = t.num;
        }
        return n;
    }
    if (t.t == TOK_ID) {
        if (!strcmp(t.name, "any") || !strcmp(t.name, "all")) {
            int any = !strcmp(t.name, "any");
            free(t.name);
            cx_advance(cx, &t);
            if (t.t != TOK_ID || strcmp(t.name, "of")) { free(t.name); return NULL; }
            free(t.name);
            cx_advance(cx, &t);
            if (t.t != TOK_ID || strcmp(t.name, "them")) { free(t.name); return NULL; }
            free(t.name);
            return node_new(any ? 4 : 5);
        }
        if (!strcmp(t.name, "count")) {
            free(t.name);
            cx_advance(cx, &t);
            if (t.t != TOK_LP) return NULL;
            cx_advance(cx, &t);
            if (t.t != TOK_NUM) return NULL;
            int arg = (int)t.num;
            free(t.name);
            cx_advance(cx, &t);
            if (t.t != TOK_RP) return NULL;
            Node *n = node_new(7);
            n->arg = arg;
            return n;
        }
        int is_fs = !strcmp(t.name, "filesize");
        if (!is_fs && strcmp(t.name, "entropy")) { free(t.name); return NULL; }
        free(t.name);
        cx_advance(cx, &t);
        if (t.t != TOK_CMP) return NULL;
        int cmp = t.op;
        cx_advance(cx, &t);
        if (t.t != TOK_NUM) return NULL;
        double val = t.dval;
        free(t.name);
        Node *n = node_new(is_fs ? 8 : 9);
        n->cmp = cmp;
        n->val = val;
        return n;
    }
    if (t.t == TOK_NUM) {
        int arg = (int)t.num;
        cx_advance(cx, &t);
        if (t.t != TOK_ID || strcmp(t.name, "of")) { free(t.name); return NULL; }
        free(t.name);
        cx_advance(cx, &t);
        if (t.t != TOK_ID || strcmp(t.name, "them")) { free(t.name); return NULL; }
        free(t.name);
        Node *n = node_new(6);
        n->arg = arg;
        return n;
    }
    return NULL;
}

static int compile_condition(kv_rule_t *r, const char *s, const char *end) {
    cx_t cx;
    memset(&cx, 0, sizeof(cx));
    cx.cur = s;
    cx.end = end;
    r->cond = parse_cond(&cx, r);
    return r->cond ? 0 : -1;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int kv_parse_strings(kv_rule_t *r, const char *s, const char *end) {
    while (s < end) {
        if (*s != '$') { s++; continue; }
        const char *ns = s + 1;
        const char *nb = ns;
        while (ns < end && (isalnum((unsigned char)*ns) || *ns == '_')) ns++;
        char *name = xstrndup(nb, ns - nb);
        while (ns < end && isspace((unsigned char)*ns)) ns++;
        if (ns >= end || *ns != '=') { free(name); s++; continue; }
        ns++;
        while (ns < end && isspace((unsigned char)*ns)) ns++;
        int type = -1;
        uint8_t *data = NULL;
        size_t dlen = 0;
        char *pat = NULL;
        if (ns < end && *ns == '"') {
            type = 1;
            ns++;
            size_t cap = 0;
            while (ns < end && *ns != '"') {
                int ch;
                if (*ns == '\\' && ns + 1 < end) {
                    ns++;
                    switch (*ns) {
                    case 'n': ch = '\n'; break;
                    case 't': ch = '\t'; break;
                    case 'r': ch = '\r'; break;
                    case '\\': ch = '\\'; break;
                    case '"': ch = '"'; break;
                    case '\'': ch = '\''; break;
                    default: ch = *ns; break;
                    }
                    ns++;
                } else {
                    ch = (unsigned char)*ns++;
                }
                if (dlen == cap) { cap = cap ? cap * 2 : 16; data = realloc(data, cap); }
                data[dlen++] = (uint8_t)ch;
            }
            if (ns < end) ns++;
        } else if (ns < end && *ns == '{') {
            type = 0;
            ns++;
            size_t cap = 0;
            while (ns < end && *ns != '}') {
                if (isspace((unsigned char)*ns)) { ns++; continue; }
                int hi = hexval(*ns++);
                int lo = hexval(*ns++);
                if (hi < 0 || lo < 0) break;
                if (dlen == cap) { cap = cap ? cap * 2 : 16; data = realloc(data, cap); }
                data[dlen++] = (uint8_t)((hi << 4) | lo);
            }
            if (ns < end) ns++;
        } else if (ns < end && *ns == '/') {
            type = 2;
            ns++;
            const char *pb = ns;
            while (ns < end && *ns != '/') {
                if (*ns == '\\') ns++;
                ns++;
            }
            pat = xstrndup(pb, ns - pb);
            if (ns < end) ns++;
        } else {
            free(name);
            s++;
            continue;
        }
        while (ns < end && isspace((unsigned char)*ns)) ns++;
        if (ns < end && *ns == ';') ns++;
        r->strs = realloc(r->strs, (r->nstr + 1) * sizeof(kv_str_t));
        kv_str_t *st = &r->strs[r->nstr++];
        st->name = name;
        st->type = type;
        st->data = data;
        st->data_len = dlen;
        st->prog = type == 2 ? re_compile(pat) : NULL;
        st->count = 0;
        st->first_off = -1;
        free(pat);
        s = ns;
    }
    return 0;
}

static int compile_rule(kv_rule_t *r, const char *text) {
    const char *s = strstr(text, "rule");
    if (!s) return -1;
    s += 4;
    while (*s && isspace((unsigned char)*s)) s++;
    const char *nb = s;
    while (*s && (isalnum((unsigned char)*s) || *s == '_')) s++;
    r->name = xstrndup(nb, s - nb);
    while (*s && isspace((unsigned char)*s)) s++;
    if (*s != '{') return -1;
    s++;
    const char *cs = strstr(s, "strings:");
    const char *cd = strstr(s, "condition:");
    if (!cd) return -1;
    if (cs && cs < cd) kv_parse_strings(r, cs + 8, cd);
    const char *eb = strrchr(cd, '}');
    const char *cend = eb ? eb : cd + strlen(cd);
    return compile_condition(r, cd + 10, cend);
}

enum {
    MASK_PE = (1u << KV_FILE_EXE) | (1u << KV_FILE_DLL) | (1u << KV_FILE_PE),
    MASK_BIN = MASK_PE | (1u << KV_FILE_SO) | (1u << KV_FILE_DYLIB) | (1u << KV_FILE_ELF),
    MASK_NONSCRIPT = 0xFFFFFFFFu
        & ~((1u << KV_FILE_TEXT) | (1u << KV_FILE_KVS) | (1u << KV_FILE_KVC)
            | (1u << KV_FILE_PY) | (1u << KV_FILE_SH) | (1u << KV_FILE_BAT))
        & ~(1u << KV_FILE_UNKNOWN),
};

typedef struct {
    const char *text;
    int sev;
    unsigned applies;
    const char *desc;
} rule_def_t;

static const rule_def_t rule_defs[] = {
    { "rule pe_mz_signature { meta: author=\"kvscanner\" strings: $mz = { 4D 5A } condition: $mz at 0 }",
      KV_SEV_LOW, 0, "PE MZ signature detected" },
    { "rule pe_high_entropy { meta: author=\"kvscanner\" strings: condition: entropy > 7.2 }",
      KV_SEV_HIGH, MASK_PE, "High entropy PE file (packed or encrypted)" },
    { "rule embedded_script { meta: author=\"kvscanner\" strings: $s1 = \"<script\" $s2 = \"<?php\" $s3 = \"eval(\" condition: any of them }",
      KV_SEV_MEDIUM, MASK_NONSCRIPT, "Embedded script content in non-script file" },
    { "rule base64_blob { meta: author=\"kvscanner\" strings: $b64 = /[A-Za-z0-9+\\/]+={0,2}/ condition: $b64 }",
      KV_SEV_MEDIUM, MASK_BIN, "Base64 blob embedded in binary file" },
    { "rule suspicious_imports { meta: author=\"kvscanner\" strings: $i1 = \"CreateRemoteThread\" $i2 = \"VirtualAlloc\" $i3 = \"WriteProcessMemory\" $i4 = \"SetWindowsHookEx\" condition: any of them }",
      KV_SEV_HIGH, MASK_BIN, "Suspicious imported function usage" },
    { "rule kvs_system_call { meta: author=\"kvscanner\" strings: $c1 = \"system(\" $c2 = \"exec(\" $c3 = \"shell(\" condition: any of them }",
      KV_SEV_CRITICAL, (1u << KV_FILE_KVS) | (1u << KV_FILE_KVC), "system()/exec()/shell() call in KVS theme script" },
};

static uint8_t *slurp_file(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    uint8_t *buf = malloc(sz ? (size_t)sz : 1);
    *len = fread(buf, 1, sz ? (size_t)sz : 1, f);
    fclose(f);
    return buf;
}

static double file_entropy(const uint8_t *data, size_t len) {
    if (!len) return 0.0;
    double freq[256] = { 0 };
    for (size_t i = 0; i < len; i++) freq[data[i]]++;
    double e = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = freq[i] / (double)len;
            e -= p * log2(p);
        }
    }
    return e;
}

static char *make_snippet(const uint8_t *data, size_t len, long off) {
    size_t start = off > 16 ? (size_t)(off - 16) : 0;
    size_t end = (size_t)(off + 48) < len ? (size_t)(off + 48) : len;
    size_t n = end - start;
    char *out = malloc(n + 1);
    size_t j = 0;
    for (size_t i = start; i < end; i++) {
        unsigned char ch = data[i];
        out[j++] = (ch >= 32 && ch < 127) ? (char)ch : '.';
    }
    out[j] = '\0';
    return out;
}

static int line_at(const uint8_t *data, size_t len, long off) {
    int line = 1;
    for (size_t i = 0; i < (size_t)off && i < len; i++)
        if (data[i] == '\n') line++;
    return line;
}

static int yara_scan_file(const char *path, kv_filetype_t type, kv_report_t *report) {
    size_t len = 0;
    uint8_t *data = slurp_file(path, &len);
    if (!data) return -1;
    double ent = file_entropy(data, len);
    int added = 0;
    int scan_strings = len <= KV_MAX_SCAN_SIZE;
    for (int r = 0; r < nrules; r++) {
        kv_rule_t *rule = &rules[r];
        if (rule->applies && !(rule->applies & (1u << (unsigned)type))) continue;
        kv_ctx_t ctx;
        ctx.data = data;
        ctx.len = len;
        ctx.entropy = ent;
        ctx.strs = rule->strs;
        ctx.nstr = rule->nstr;
        if (scan_strings)
            for (int i = 0; i < rule->nstr; i++) kv_str_match(&rule->strs[i], data, len);
        if (!kv_eval(rule->cond, &ctx)) continue;
        long off = -1;
        for (int i = 0; i < rule->nstr; i++) {
            if (rule->strs[i].count > 0 && (off < 0 || rule->strs[i].first_off < off))
                off = rule->strs[i].first_off;
        }
        int line = off < 0 ? -1 : line_at(data, len, off);
        char *snip = off < 0 ? NULL : make_snippet(data, len, off);
        kv_report_add_finding(report, path, rule->name, rule->desc, rule->sev, line, snip);
        free(snip);
        added++;
    }
    free(data);
    return added;
}

static void kv_node_free(Node *n) {
    if (!n) return;
    kv_node_free(n->left);
    kv_node_free(n->right);
    free(n);
}

static int yara_init(void) {
    nrules = (int)(sizeof(rule_defs) / sizeof(rule_defs[0]));
    rules = calloc(nrules, sizeof(kv_rule_t));
    if (!rules) return -1;
    for (int i = 0; i < nrules; i++) {
        kv_rule_t *r = &rules[i];
        memset(r, 0, sizeof(*r));
        if (compile_rule(r, rule_defs[i].text) != 0) return -1;
        r->desc = xstrdup(rule_defs[i].desc);
        r->sev = rule_defs[i].sev;
        r->applies = rule_defs[i].applies;
    }
    return 0;
}

static void yara_cleanup(void) {
    for (int i = 0; i < nrules; i++) {
        kv_rule_t *r = &rules[i];
        free(r->name);
        free(r->desc);
        for (int j = 0; j < r->nstr; j++) {
            free(r->strs[j].name);
            free(r->strs[j].data);
            if (r->strs[j].prog) {
                re_prog_t *p = r->strs[j].prog;
                for (int k = 0; k < p->nclass; k++) {
                    free(p->classes[k].lo);
                    free(p->classes[k].hi);
                }
                free(p->classes);
                free(p->code);
                free(p);
            }
        }
        free(r->strs);
        kv_node_free(r->cond);
    }
    free(rules);
    rules = NULL;
    nrules = 0;
}

kv_engine_t yara_engine = {
    .init = yara_init,
    .scan_file = yara_scan_file,
    .cleanup = yara_cleanup,
};
