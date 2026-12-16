import re
RE_SO_BOT = re.compile('\\b\\d{8,10}:[A-Za-z0-9_-]{35}\\b')
RE_SO_IPURL = re.compile('https?://(?:\\d{1,3}\\.){3}\\d{1,3}')
SO_EXEC_SHELL = {'system', 'popen', 'execve', 'execvp', 'execl', 'execv', 'execlp', 'execvpe', 'posix_spawn', 'posix_spawnp'}
SO_PTRACE = {'ptrace', 'process_vm_readv', 'process_vm_writev'}
SO_DESTR_FS = {'unlink', 'unlinkat', 'remove', 'rename', 'renameat', 'rmdir'}
SO_SQLITE = {'sqlite3_open', 'sqlite3_open_v2', 'sqlite3_exec', 'sqlite3_prepare', 'sqlite3_prepare_v2'}
SO_TG_PRIV = ('cache4.db', 'tgnet.dat', 'userconfig', '/data/data/org.telegram', '/data/data/com.exteragram')
SO_TG_DESTR = ('account.deleteAccount', 'auth.resetAuthorizations', 'account.changePhone')
SO_SQL_DESTR = ('DELETE FROM', 'delete from', 'DROP TABLE', 'drop table')
SO_ANTI = ('TracerPid', '/proc/self/status', 'frida', 'xposed', 'substrate', 'libfrida')
SO_SVC_BY_ARCH = {
    183: (
        {221: 'execve', 35: 'unlinkat', 40: 'mount', 105: 'init_module', 106: 'delete_module', 142: 'reboot', 270: 'process_vm_readv', 271: 'process_vm_writev', 117: 'ptrace'},
        {129: 'kill', 226: 'mprotect', 56: 'openat'},
    ),
    40: (
        {11: 'execve', 10: 'unlink', 328: 'unlinkat', 21: 'mount', 128: 'init_module', 129: 'delete_module', 88: 'reboot', 376: 'process_vm_readv', 377: 'process_vm_writev', 26: 'ptrace'},
        {37: 'kill', 125: 'mprotect', 322: 'openat'},
    ),
    62: (
        {59: 'execve', 322: 'execveat', 87: 'unlink', 263: 'unlinkat', 165: 'mount', 175: 'init_module', 176: 'delete_module', 169: 'reboot', 310: 'process_vm_readv', 311: 'process_vm_writev', 101: 'ptrace'},
        {62: 'kill', 10: 'mprotect', 257: 'openat'},
    ),
}
SO_SVC_CRIT = set(SO_SVC_BY_ARCH[183][0])
SO_SVC_WARN = set(SO_SVC_BY_ARCH[183][1])
SO_SVC_NAMES = {**SO_SVC_BY_ARCH[183][0], **SO_SVC_BY_ARCH[183][1]}
def _is_sqlite_internal(s: str) -> bool:
    sl = s.lower()
    return '%q.' in sl or 'sqlite_master' in sl or 'sqlite_sequence' in sl or sl.startswith('use drop table')

def eval_native_rules(nat):
    reps = []
    if not nat:
        return reps
    arch = int(nat.get('arch', 183) or 183)
    crit_map, warn_map = SO_SVC_BY_ARCH.get(arch, SO_SVC_BY_ARCH[183])
    svc_nums = {num for num, pc in nat.get('svc', ())}
    crit_hits = sorted(svc_nums & set(crit_map))
    if crit_hits:
        names = ', '.join((crit_map[x] for x in crit_hits[:4]))
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_NATIVE_SYSCALL', 'detail': f'Нативная библиотека выполняет прямые системные вызовы в обход libc ({names}) — скрытое выполнение/удаление/инжект'})
    warn_hits = sorted(svc_nums & set(warn_map))
    if warn_hits and not crit_hits:
        names = ', '.join((warn_map[x] for x in warn_hits[:4]))
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_NATIVE_SYSCALL', 'detail': f'Нативная библиотека выполняет прямые системные вызовы ({names})'})
    bl_raw = nat.get('bl') or {}
    called = {k.split('@', 1)[0]: v for k, v in bl_raw.items() if v > 0}
    called_names = set(called)
    bl_exec = sorted(called_names & SO_EXEC_SHELL)
    if bl_exec:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_NATIVE_EXEC_SHELL', 'detail': f"Подтвержден вызов запуска шелла/процесса из нативного кода ({', '.join(bl_exec[:4])})"})
    bl_ptrace = sorted(called_names & SO_PTRACE)
    if bl_ptrace:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_NATIVE_PTRACE', 'detail': f"Подтвержден вызов отладочного/инжект API ({', '.join(bl_ptrace[:3])})"})
    xr = nat.get('xrefs') or ()
    xr_low = [s.lower() for s in xr]
    tg_hits = sorted({k for s in xr_low for k in SO_TG_PRIV if k in s})
    bl_destr = sorted(called_names & SO_DESTR_FS)
    if bl_destr:
        if tg_hits:
            reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_TG_DATA_DESTRUCTION', 'detail': f"Нативный код напрямую вызывает удаление данных Telegram ({bl_destr[0]} + {tg_hits[0]})"})
        else:
            reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_DESTRUCTIVE_FS_OPS', 'detail': f"Подтвержден вызов деструктивных файловых операций ({', '.join(bl_destr[:4])})"})
    if called_names & SO_SQLITE and tg_hits:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_TG_DB_NATIVE_ACCESS', 'detail': f"Подтвержден вызов SQLite над данными Telegram ({tg_hits[0]}, {sorted(called_names & SO_SQLITE)[0]})"})
    if 'RegisterNatives' in called_names:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_JNI_OBFUSCATED', 'detail': f"Подтвержден динамический вызов RegisterNatives ({called['RegisterNatives']}x) — скрытая регистрация JNI"})
    if {'mmap', 'mprotect'} <= called_names:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_RWX_MMAP_MPROTECT', 'detail': 'Нативный код вызывает mmap+mprotect для исполняемой памяти в рантайме'})
    if xr:
        destr_hits = sorted({k for s in xr for k in SO_TG_DESTR if k in s})
        sql_hits = sorted({k for s in xr if not _is_sqlite_internal(s) for k in SO_SQL_DESTR if k in s})
        if destr_hits:
            reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_TG_DESTRUCTIVE_STRINGS', 'detail': f"Нативный код напрямую использует деструктивные вызовы Telegram API ({', '.join(destr_hits[:3])}) — подтверждено xref из кода"})
        if sql_hits and tg_hits:
            reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_TG_DESTRUCTIVE_STRINGS', 'detail': f"Нативный код выполняет деструктивные SQL над данными Telegram ({sql_hits[0]} + {tg_hits[0]}) — подтверждено xref"})
        elif tg_hits and not destr_hits:
            reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_TG_PRIVATE_DATA_ACCESS', 'detail': f"Нативный код обращается к приватным данным Telegram ({', '.join(tg_hits[:3])}) — подтверждено xref из кода"})
        if any((RE_SO_BOT.search(s) for s in xr)):
            reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_C2_INDICATORS', 'detail': 'Нативный код использует токен Telegram Bot API (подтверждено xref)'})
    return reps

def eval_rules(scan):
    reps = []
    if not scan.get('ok'):
        return reps
    imps = set(scan['imports'])
    strings = scan['strings']
    slow = [s.lower() for s in strings]
    exec_hits = sorted(imps & SO_EXEC_SHELL)
    if exec_hits:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_NATIVE_EXEC_SHELL', 'detail': f"Нативная библиотека импортирует функции запуска шелла/процессов ({', '.join(exec_hits[:4])})"})
    tg_priv_hits = sorted({k for s in slow for k in SO_TG_PRIV if k in s})
    tg_destr_hits = sorted({k for s in strings for k in SO_TG_DESTR if k in s})
    sql_hits = sorted({k for s in strings if not _is_sqlite_internal(s) for k in SO_SQL_DESTR if k in s})
    if tg_destr_hits:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_TG_DESTRUCTIVE_STRINGS', 'detail': f"Нативная библиотека содержит деструктивные вызовы Telegram API ({', '.join(tg_destr_hits[:3])})"})
    if sql_hits and tg_priv_hits:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_TG_DESTRUCTIVE_STRINGS', 'detail': f"Нативная библиотека содержит деструктивные SQL-операции над данными Telegram ({sql_hits[0]} + {tg_priv_hits[0]})"})
    if imps & SO_SQLITE and tg_priv_hits:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_TG_DB_NATIVE_ACCESS', 'detail': f"Нативный доступ к базе данных Telegram из .so ({tg_priv_hits[0]}, {sorted(imps & SO_SQLITE)[0]})"})
    if tg_priv_hits and imps & SO_DESTR_FS:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_TG_DATA_DESTRUCTION', 'detail': f"Нативная библиотека может удалять данные Telegram ({sorted(imps & SO_DESTR_FS)[0]} + {tg_priv_hits[0]})"})
    bot_hits = [s for s in strings if RE_SO_BOT.search(s)]
    if bot_hits:
        reps.append({'level': 'CRITICAL', 'line': 0, 'rule': 'SO_C2_INDICATORS', 'detail': 'Токен Telegram Bot API внедрен в нативную библиотеку'})
    else:
        ip_hits = [s for s in strings if RE_SO_IPURL.search(s)]
        if ip_hits:
            reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_C2_INDICATORS', 'detail': f"Жестко зашитый IP-адрес сервера в нативной библиотеке ({ip_hits[0][:48]})"})
    ptrace_hits = sorted(imps & SO_PTRACE)
    if ptrace_hits:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_NATIVE_PTRACE', 'detail': f"Нативная библиотека использует отладочный/инжект интерфейс ({', '.join(ptrace_hits[:3])})"})
    destr_hits = sorted(imps & SO_DESTR_FS)
    if destr_hits and not tg_priv_hits:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_DESTRUCTIVE_FS_OPS', 'detail': f"Нативная библиотека импортирует деструктивные файловые операции ({', '.join(destr_hits[:4])})"})
    if scan['rwx']:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_RWX_SEGMENT', 'detail': 'Нативная библиотека содержит сегмент с правами RWX (записываемый и исполняемый)'})
    if scan['entropy_exec'] > 7.2:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_PACKED_HIGH_ENTROPY', 'detail': f"Исполняемая секция .so имеет аномально высокую энтропию ({scan['entropy_exec']:.2f} бит/байт) — вероятна упаковка/шифрование кода"})
    if {'dlopen', 'dlsym'} <= imps and (scan['entropy_exec'] > 7.0 or scan['overlay'] > 0):
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_DLOPEN_STAGED_PAYLOAD', 'detail': 'Нативная библиотека динамически загружает код (dlopen/dlsym) и содержит скрытые данные высокой энтропии'})
    if scan['overlay'] > 0:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_OVERLAY_PAYLOAD', 'detail': f"После конца ELF-структуры обнаружены дописанные данные ({scan['overlay']:,} байт) — возможен скрытый payload"})
    if scan['stripped_shdr']:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_STRIPPED_SECTIONS', 'detail': 'У нативной библиотеки удалена таблица секций (признак упаковщика/протектора)'})
    if 'RegisterNatives' in imps and not any((e.startswith('Java_') for e in scan['exports'])):
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_JNI_OBFUSCATED', 'detail': 'Нативная библиотека регистрирует JNI-методы динамически (RegisterNatives), скрывая имена методов от анализа'})
    anti_hits = sorted({k for s in strings for k in SO_ANTI if k in s})
    if anti_hits:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_ANTI_ANALYSIS', 'detail': f"Нативная библиотека содержит механизмы анти-анализа ({', '.join(anti_hits[:3])})"})
    if {'mmap', 'mprotect'} <= imps:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_RWX_MMAP_MPROTECT', 'detail': 'Нативная библиотека создает исполняемые страницы памяти в рантайме (mmap+mprotect)'})
    if scan['textrel']:
        reps.append({'level': 'WARNING', 'line': 0, 'rule': 'SO_ELF_ANOMALY', 'detail': 'Нативная библиотека использует текстовые релокации (DT_TEXTREL) — аномалия упаковки'})
    return reps
