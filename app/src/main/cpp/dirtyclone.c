        int best_score = -1000;
        for (int i = 0; i < sym_count; i++) {
            if (syms[i].st_name == 0 || syms[i].st_value == 0 || syms[i].st_size == 0)
                continue;
            const char *name = dynstr + syms[i].st_name;
            int prio = -1;
            for (int k = 0; TARGET_SYMBOLS[k]; k++) {
                if (strcmp(name, TARGET_SYMBOLS[k]) == 0) { prio = k; break; }
            }
            if (prio < 0) continue;
            int fits = syms[i].st_size >= (uint64_t)(payload_size + 80);
            int score = (fits ? 100 : 0) - prio;
            if (score > best_score) {
                best_score = score;
                result->func_offset = syms[i].st_value;
                result->func_size = syms[i].st_size;
                result->found = 1;
                log_append("ELF: FOUND %s\n", name);
                log_append("ELF:   offset = 0x%llx\n",
                           (unsigned long long)result->func_offset);
                log_append("ELF:   size   = %llu bytes%s\n",
                           (unsigned long long)result->func_size,
                           fits ? "" : " (may be too small)");
            }
        }
