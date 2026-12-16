import ast
import re
from collections import deque
from textwrap import dedent
from .taint_flow import IntentEngine

_MAX_CHARS = 262144
_MAX_LINES = 8192
_MAX_PARSE = 128
_MAX_REPORTS = 64
_COMMENT = re.compile(r'\x23|//|/\*|[\x22\x27`]|\\.')
_CALL = re.compile(r'\b(?:(def|class|function)\s+)?(\w+)\s*\(')
_SCOPE = re.compile(r'^\s*(?:async\s+)?(?:def|class)\s+')
_LOOP = re.compile(r'\b(?:for|while)\b')
_SEND = {'sendMessage', 'send_message', 'sendText', 'sendTextMessage', 'send_text', 'sendSticker'}


def _mask(lines):
    end = ''
    for number, line in enumerate(lines):
        pos = 0
        parts = []
        hidden = bool(end)
        while pos < len(line):
            if end:
                stop = line.find(end, pos)
                if stop < 0:
                    break
                if end != '*/':
                    i = stop
                    while i > pos and line[i - 1] == '\\':
                        i -= 1
                    if (stop - i) % 2:
                        pos = stop + 1
                        continue
                pos = stop + len(end)
                end = ''
                continue
            match = _COMMENT.search(line, pos)
            if not match:
                parts.append(line[pos:])
                break
            parts.append(line[pos:match.start()])
            mark = match.group()
            if mark in ('#', '//'):
                if mark == '//' and not line[:match.start()].strip():
                    hidden = True
                break
            parts.append(' ')
            pos = match.end()
            if mark == '/*':
                hidden = True
                end = '*/'
            elif not mark.startswith('\\'):
                end = mark
                if mark != '`' and line.startswith(mark * 2, pos):
                    end = mark * 3
                    pos += 2
        if hidden or end:
            lines[number] = ''
        if end in ('"', "'") and (len(line) - len(line.rstrip('\\'))) % 2 == 0:
            end = ''
        yield ''.join(parts)


def _fragments(lines, error_line, stats):
    pivot = min(max(error_line - 1, 0), len(lines))
    pending = deque([(0, pivot), (pivot + 1, len(lines))])
    remaining = 4 * _MAX_CHARS
    while pending:
        start, stop = pending.popleft()
        if start >= stop:
            continue
        if stats['attempts'] >= _MAX_PARSE:
            stats['limited'] = True
            break
        if stats['attempts'] == _MAX_PARSE - 1 and stop - start > 1:
            stats['limited'] = True
            while stop > start and not lines[stop - 1].strip():
                stop -= 1
            if stop == start:
                continue
            start = stop - 1
        source = '\n'.join(lines[start:stop])
        if not source.strip():
            continue
        remaining -= len(source)
        if remaining < 0:
            stats['limited'] = True
            break
        stats['attempts'] += 1
        source = dedent(source)
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            if stop - start > 1:
                bad = min(stop - 1, start + max(0, (exc.lineno or 1) - 1))
                after = bad + 1
                while after < stop and lines[after] == lines[bad]:
                    after += 1
                pending.extend(((start, bad), (after, stop)))
            continue
        except (ValueError, RecursionError, OverflowError):
            stats['limited'] = True
            continue
        if tree.body:
            ast.increment_lineno(tree, start)
            stats['fragments'] += 1
            yield tree, source


def scan_partial(source, error_line, reports, tables, capability, safe_import):
    stats = dict(attempts=0, fragments=0, findings=0, limited=len(source) > _MAX_CHARS)
    breaks = source.count('\n') + source.count('\r') - source.count('\r\n')
    stats['lines'] = max(1, breaks + int(not source.endswith(('\n', '\r'))), error_line)
    text = source[:_MAX_CHARS].replace('\r\n', '\n').replace('\r', '\n')
    lines = text.split('\n', _MAX_LINES)
    if len(lines) > _MAX_LINES:
        stats['limited'] = True
        lines.pop()
    calls, strings = tables
    seen = {(r['rule'], r['line']) for r in reports}

    def add(level, rule, line, detail):
        if (rule, line) in seen:
            return
        if stats['findings'] >= _MAX_REPORTS:
            stats['limited'] = True
            return
        seen.add((rule, line))
        reports.append(dict(level=level, rule=rule, line=line, detail=detail[:512], partial=True))
        stats['findings'] += 1

    def check_call(fn, number):
        if fn in calls:
            level, rule, detail = calls[fn]
            add(level, rule, number, detail)
        elif fn in ('eval', 'exec', 'compile'):
            rule = 'DYNAMIC_CODE_COMPILATION' if fn == 'compile' else 'DYNAMIC_CODE_EXECUTION'
            add('WARNING', rule, number, f'Динамический вызов {fn}')

    dialogs = loop = -1000
    for number, code in enumerate(_mask(lines), 1):
        if _SCOPE.match(code):
            dialogs = loop = -1000
        if _LOOP.search(code):
            loop = number
        for match in _CALL.finditer(code):
            if match[1]:
                continue
            fn = match[2]
            if fn in ('getDialogs', 'get_dialogs', 'TL_messages_getDialogs'):
                dialogs = number
            elif fn in _SEND and number - dialogs <= 96 and dialogs <= loop <= number:
                add('CRITICAL', 'MESSAGE_SPAM_FLOOD_LOOP', number, 'Признаки массовой рассылки по списку диалогов')
                dialogs = -1000
            check_call(fn, number)

    for tree, code in _fragments(lines, error_line, stats):
        for count, node in enumerate(ast.walk(tree), 1):
            if count > 20000:
                stats['limited'] = True
                break
            if isinstance(node, ast.ImportFrom) and (node.module or '').split('.')[0] == 'ctypes' or (
                    isinstance(node, ast.Import) and any(a.name.split('.')[0] == 'ctypes' for a in node.names)):
                add('WARNING', 'CTYPES_NATIVE_ACCESS', node.lineno, 'Импорт ctypes')
            if isinstance(node, ast.Call):
                fn = getattr(node.func, 'id', '') or getattr(node.func, 'attr', '')
                check_call(fn, node.lineno)
                if fn == '__import__' and not safe_import(node):
                    add('WARNING', 'DYNAMIC_CODE_EXECUTION', node.lineno, 'Динамический вызов __import__')
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                owner = getattr(node.func.value, 'id', '')
                if (owner == 'os' and node.func.attr in ('system', 'popen')) or (
                        owner == 'subprocess' and node.func.attr in ('Popen', 'run', 'call', 'check_call', 'check_output')):
                    add('WARNING', 'PROCESS_SHELL_EXEC', node.lineno, 'Вызов системной команды')
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.end_lineno != node.lineno:
                    continue
                value = node.value.lower()
                for sub, (level, rule, detail) in strings:
                    if sub in value:
                        add(level, rule, node.lineno, detail.replace('{val[:60]}', sub))
        else:
            for analyze in (lambda: IntentEngine.analyze(tree, code)[0], lambda: capability(tree)):
                try:
                    for item in analyze():
                        add(item['level'], item['rule'], item['line'], item['detail'])
                except Exception:
                    stats['limited'] = True
    return stats
