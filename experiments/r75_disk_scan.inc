/* Inserted into wstore_query_ex before the normal scan. The experiment runs a
 * single-threaded, read-only query over port-homogeneous blocks. A rejected
 * precondition must abort the run rather than silently change a plan. */
if (r75_plan >= 0) {
    if (!use_directory || !ws->dir_has_inline_ids || !want_groups ||
        want_factorized != 1 || want_intervals || want_raw) abort();
    const int allow_inline = r75_plan >= 3;
    for (int p = 0; p < pg_len; ++p) {
        for (int b = 0; b < plans[p].n_blocks; ++b) {
            const BlockCand *block = &plans[p].blocks[b];
            const i64 gid = block->gid, lo = block->lo, hi = block->hi;
            const int n = block->slot_count;
            if (block->mixed_ports || n <= 0 || n > 256 || lo > hi) abort();
            const ParentRunsC *run = &plans[p].default_run;
            if (block->same_port != -1) {
                for (int s = 0; s < plans[p].n_spec; ++s) {
                    if (plans[p].spec_runs[s].port == block->same_port) {
                        run = &plans[p].spec_runs[s].run;
                        break;
                    }
                }
            }
            const int ix = runs_position(run, (i128)lo);
            const int first = ix < 0 ? -1 : run->owners[ix];
            const int change = ix+1 < run->len && run->starts[ix+1] <= (i128)hi;
            if (first < 0 && !change) continue;  /* No compatible window hits. */
            res->block_visits++;
            const int uniform = r75_plan != 0 && !change;
            const int known_times = n <= 2 || lo == hi;
            const int decode = !uniform && !known_times;
            const int shared = uniform || lo == hi;
            const int ids_inline = shared && allow_inline;
            i64 group_lo = 0, group_hi = 0;
            if (shared) {
                i64 dummy;
                if (first < 0) abort();
                /* Both endpoints of F are monotone. The common interval can
                 * be empty. A separate exact branch pass handles this case. */
                parent_feasible(&entries[first], (i128)lo, &dummy, &group_hi);
                parent_feasible(&entries[first], (i128)hi, &group_lo, &dummy);
                gmap_update(&fac_gmap, entries[first].record_id, group_lo, group_hi);
            }
            if (decode) {
                p_sqlite3_reset(ws->st_exact);
                p_sqlite3_bind_int64(ws->st_exact, 1, gid);
                if (p_sqlite3_step(ws->st_exact) != SQLITE_ROW) abort();
                const uint8_t *blob = (const uint8_t*)p_sqlite3_column_blob(ws->st_exact, 0);
                const int bytes = p_sqlite3_column_bytes(ws->st_exact, 0);
                if (decode_times_c(blob, bytes, lo, hi, n, ws->time_codec, times_buf)) abort();
                ++res->exact_blocks;
                res->exact_bytes += bytes;
                p_sqlite3_reset(ws->st_exact);
            } else {
                ++res->skipped_blocks;
            }
            /* dir_ids is sorted by ID, not by time. On a nonuniform block,
             * every arm needs the slot-ordered ID sequence from blocks.nav. */
            const uint8_t *nav = NULL, *offsets = NULL;
            const int width = block->id_width;
            if (ids_inline) {
                if (width < 0 || width > 8 || (width && !block->has_inline_ids)) abort();
                if (width) offsets = ws->dir_ids_buf + block->ids_off;
                res->directory_id_bytes += width * n;
                ++res->nav_certified_blocks;
            } else {
                p_sqlite3_reset(ws->st_nav);
                p_sqlite3_bind_int64(ws->st_nav, 1, gid);
                if (p_sqlite3_step(ws->st_nav) != SQLITE_ROW ||
                    p_sqlite3_column_bytes(ws->st_nav, 0) != 22*n) abort();
                nav = (const uint8_t*)p_sqlite3_column_blob(ws->st_nav, 0);
                res->nav_bytes += 22*n;
            }
            for (int i = 0; i < n; ++i) {
                int owner = first;
                if (!shared) {
                    const i64 t = decode ? times_buf[i] : (i ? hi : lo);
                    owner = runs_at(run, (i128)t);
                    if (owner < 0) continue;
                    i64 l, h;
                    parent_feasible(&entries[owner], (i128)t, &l, &h);
                    gmap_update(&fac_gmap, entries[owner].record_id, l, h);
                }
                i64 nid;
                if (!ids_inline) {
                    memcpy(&nid, nav + i*22, 8);
                } else {
                    u64 delta = 0;
                    for (int j = 0; j < width; ++j)
                        delta |= (u64)offsets[i*width+j] << (8*j);
                    nid = (i64)((i128)block->id_base + (i128)(width ? delta : (u64)i));
                }
                /* The same run encoder is used for every arm. P_grp needs the
                 * owner and event IDs, not the individual F intervals. */
                PUSH_BRUN(nid, 1, entries[owner].record_id, 0, 0);
            }
            if (!ids_inline) p_sqlite3_reset(ws->st_nav);
        }
    }
    b_uncert = res->exact_blocks;
} else
