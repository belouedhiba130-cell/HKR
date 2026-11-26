#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
opsh (version simple) - Mini-shell en Python - UIR / ESIN

Usage :  ./opsh_simple.py             mode interactif
         ./opsh_simple.py script.opsh mode script (if / for / while)
         ./opsh_simple.py -c "cmd"    une seule commande
"""
import atexit, glob, os, re, shlex, signal, sys

# ---------------------------------------------------------------- état global
last_status = 0        # $?
last_bg = ""           # $!
history = []           # builtin 'past'
bg_pids = set()        # processus d'arrière-plan à récolter (SIGCHLD)

# alias : nom opsh -> commande réelle
ALIASES = {"list": "ls", "show": "cat", "copy": "cp", "move": "mv",
           "del": "rm", "newdir": "mkdir", "newfile": "touch"}

# ------------------------------------------------------------------- signaux
def on_sigchld(signum, frame):
    """SIGCHLD : un fils de fond a fini -> waitpid pour éviter le zombie.
    On n'attend que NOS pid de fond (waitpid(-1) volerait les autres)."""
    for pid in list(bg_pids):
        try:
            done, _ = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            bg_pids.discard(pid)
            continue
        if done:
            bg_pids.discard(pid)
            print(f"\n[done] {pid}")

# ----------------------------------------------------------------- builtins
def b_go(args):
    try:
        os.chdir(args[0] if args else os.path.expanduser("~"))
        return 0
    except OSError as e:
        print(f"go: {e.strerror}", file=sys.stderr)
        return 1

def b_quit(args):
    raise SystemExit(int(args[0]) if args else last_status)

def b_path(args):
    print(os.getcwd())
    return 0

def b_say(args):
    print(" ".join(args))
    return 0

def b_info(args):
    print("""Builtins : go quit path say info past osinfo export
Alias    : list show copy move del newdir newfile
Pipe     : cmd1 -> cmd2        Redirections : > >> < 2>
Fond     : cmd &               Variables    : $VAR ${VAR} $? $!
Substitution : $(cmd) `cmd`    Script : if / for / while""")
    return 0

def b_past(args):
    for i, h in enumerate(history, 1):
        print(f"{i:4}  {h}")
    return 0

def b_osinfo(args):
    print("Systèmes d’Exploitation –- UIR/ESIN")
    return 0

def b_export(args):
    for a in args:
        name, _, value = a.partition("=")
        os.environ[name] = value
    return 0

BUILTINS = {"go": b_go, "quit": b_quit, "path": b_path, "say": b_say,
            "info": b_info, "past": b_past, "osinfo": b_osinfo, "export": b_export}

# ---------------------------------------------------------------- expansion
def run_capture(cmd):
    """$(cmd) : fork, la sortie du fils va dans un pipe, le père la lit."""
    sys.stdout.flush()
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        os.dup2(w, 1)
        os.close(w)
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        code = run_line(cmd)
        sys.stdout.flush()
        os._exit(code)
    os.close(w)
    out = b""
    while True:
        chunk = os.read(r, 4096)
        if not chunk:
            break
        out += chunk
    os.close(r)
    os.waitpid(pid, 0)
    return out.decode(errors="replace").rstrip("\n")

def expand(line):
    """$(...), `...`, $?, $!, ${VAR}, $VAR"""
    line = re.sub(r"\$\(([^)]*)\)|`([^`]*)`",
                  lambda m: run_capture(m.group(1) or m.group(2)), line)
    line = line.replace("$?", str(last_status)).replace("$!", str(last_bg))
    return re.sub(r"\$\{(\w+)\}|\$(\w+)",
                  lambda m: os.environ.get(m.group(1) or m.group(2), ""), line)

# ------------------------------------------------------------- redirections
W = os.O_WRONLY | os.O_CREAT
REDIRS = {"<": (0, os.O_RDONLY), ">": (1, W | os.O_TRUNC),
          ">>": (1, W | os.O_APPEND), "2>": (2, W | os.O_TRUNC)}

def parse_stage(text):
    """'cmd args > f' -> (['cmd','args'], [(fd, flags, 'f')])"""
    words, args, redirs, i = shlex.split(text), [], [], 0
    while i < len(words):
        if words[i] in REDIRS:
            if i + 1 >= len(words):
                raise ValueError(f"fichier manquant après {words[i]}")
            fd, flags = REDIRS[words[i]]
            redirs.append((fd, flags, words[i + 1]))
            i += 2
        else:
            args.append(words[i])
            i += 1
    if not args:
        raise ValueError("commande manquante")
    return args, redirs

def apply_redirs(redirs):
    """Remplace le descripteur 0/1/2 par le fichier (dup2)."""
    for fd, flags, path in redirs:
        f = os.open(path, flags, 0o644)
        os.dup2(f, fd)
        os.close(f)

# ---------------------------------------------------------------- exécution
def run_builtin_here(args, redirs):
    """Builtin seul : exécuté DANS le shell (go doit changer NOTRE répertoire).
    Les redirections sont faites puis annulées en restaurant les fd."""
    sys.stdout.flush()
    saved = {fd: os.dup(fd) for fd in {r[0] for r in redirs}}
    try:
        apply_redirs(redirs)
        return BUILTINS[args[0]](args[1:]) or 0
    except OSError as e:
        print(f"opsh: {e.filename}: {e.strerror}", file=sys.stderr)
        return 1
    finally:
        sys.stdout.flush()
        for fd, s in saved.items():
            os.dup2(s, fd)
            os.close(s)

def child(args, redirs, fd_in, fd_out, to_close, bg):
    """Code du FILS après fork : branche pipes/redirections puis exec."""
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    if not bg:
        signal.signal(signal.SIGINT, signal.SIG_DFL)   # Ctrl+C tue le fils
    if fd_in is not None:
        os.dup2(fd_in, 0)
    elif bg:
        os.dup2(os.open(os.devnull, os.O_RDONLY), 0)   # le fond ne lit pas le clavier
    if fd_out is not None:
        os.dup2(fd_out, 1)
    for fd in to_close:
        os.close(fd)
    try:
        apply_redirs(redirs)
    except OSError as e:
        print(f"opsh: {e.filename}: {e.strerror}", file=sys.stderr)
        os._exit(1)
    args[0] = ALIASES.get(args[0], args[0])
    if args[0] in BUILTINS:                            # builtin dans un pipe
        code = BUILTINS[args[0]](args[1:]) or 0
        sys.stdout.flush()
        os._exit(code)
    try:
        os.execvp(args[0], args)                       # remplace le processus
    except OSError:
        print(f"opsh: {args[0]}: commande introuvable", file=sys.stderr)
        os._exit(127)

def run_line(line):
    """Exécute une ligne : variables, pipes '->', redirections, '&'."""
    global last_status, last_bg
    line = line.strip()
    if not line or line.startswith("#"):
        return last_status
    try:
        line = expand(line)
        bg = line.endswith("&")
        if bg:
            line = line[:-1].strip()
        m = re.fullmatch(r"(\w+)=(.*)", line)          # VAR=valeur
        if m:
            os.environ[m.group(1)] = m.group(2).strip("'\"")
            last_status = 0
            return 0
        stages = [parse_stage(s) for s in re.split(r"\s*->\s*", line)]
    except ValueError as e:
        print(f"opsh: erreur de syntaxe: {e}", file=sys.stderr)
        last_status = 2
        return 2

    first = ALIASES.get(stages[0][0][0], stages[0][0][0])
    if len(stages) == 1 and not bg and first in BUILTINS:
        stages[0][0][0] = first
        last_status = run_builtin_here(*stages[0])
        return last_status

    sys.stdout.flush()
    pids, prev = [], None
    for i, (args, redirs) in enumerate(stages):
        r = w = None
        if i < len(stages) - 1:
            r, w = os.pipe()                           # pipe = tampon du noyau
        pid = os.fork()
        if pid == 0:
            child(args, redirs, prev, w, [fd for fd in (prev, r, w) if fd is not None], bg)
        if prev is not None:
            os.close(prev)                             # le père ferme ses copies
        if w is not None:
            os.close(w)
        prev = r
        pids.append(pid)

    if bg:
        bg_pids.update(pids)
        last_bg = pids[-1]
        print(f"[bg] {last_bg}")
        on_sigchld(0, None)                            # au cas où il serait déjà fini
        last_status = 0
        return 0

    signal.signal(signal.SIGINT, signal.SIG_IGN)       # le shell survit à Ctrl+C
    try:
        for pid in pids:
            _, st = os.waitpid(pid, 0)
        code = os.WEXITSTATUS(st) if os.WIFEXITED(st) else 128 + os.WTERMSIG(st)
    finally:
        signal.signal(signal.SIGINT, signal.default_int_handler)
    if code == 130:
        print()
    last_status = code
    return code

# ------------------------------------------------------------------- script
def to_lines(text):
    """Texte -> liste d'instructions (coupe sur ';', ignore les commentaires).
    Limite : un ';' dans des guillemets est aussi coupé."""
    out = []
    for raw in text.splitlines():
        if raw.strip().startswith("#"):
            continue
        for part in raw.split(";"):
            part = part.strip()
            w = part.split(None, 1)
            if len(w) == 2 and w[0] in ("then", "do", "else"):
                out += w                               # 'then cmd' -> 'then', 'cmd'
            elif part:
                out.append(part)
    return out

def block_end(lines, i):
    """Indice du fi/done qui ferme le bloc ouvert en lines[i]."""
    depth = 0
    for k in range(i, len(lines)):
        w = lines[k].split()[0]
        if w in ("if", "for", "while"):
            depth += 1
        elif w in ("fi", "done"):
            depth -= 1
            if depth == 0:
                return k
    raise SyntaxError("bloc non terminé (fi / done manquant)")

def split_else(body):
    depth = 0
    for k, l in enumerate(body):
        w = l.split()[0]
        if w in ("if", "for", "while"):
            depth += 1
        elif w in ("fi", "done"):
            depth -= 1
        elif w == "else" and depth == 0:
            return body[:k], body[k + 1:]
    return body, []

def run_lines(lines):
    status, i = 0, 0
    while i < len(lines):
        word = lines[i].split()[0]
        if word not in ("if", "for", "while"):
            status = run_line(lines[i])
            i += 1
            continue
        j = block_end(lines, i)
        head = lines[i].split(None, 1)[1] if len(lines[i].split()) > 1 else ""
        body = lines[i + 2:j]                          # lines[i+1] = then / do
        if word == "if":                               # vrai si la commande retourne 0
            yes, no = split_else(body)
            status = run_lines(yes) if run_line(head) == 0 else run_lines(no)
        elif word == "for":                            # for x in a b c
            parts = shlex.split(expand(head))
            for item in parts[2:]:
                os.environ[parts[0]] = item
                status = run_lines(body)
        else:                                          # while cmd
            while run_line(head) == 0:
                status = run_lines(body)
        i = j + 1
    return status

def run_text(text):
    try:
        return run_lines(to_lines(text))
    except (SyntaxError, IndexError) as e:
        print(f"opsh: erreur: {e}", file=sys.stderr)
        return 2

# --------------------------------------------------------------------- REPL
def completer(text, state):
    opts = [c for c in list(BUILTINS) + list(ALIASES) if c.startswith(text)]
    opts += glob.glob(text + "*")
    return opts[state] if state < len(opts) else None

def setup_readline():
    try:
        import readline
    except ImportError:
        return
    hist = os.path.expanduser("~/.opsh_history")
    readline.set_completer(completer)
    readline.set_completer_delims(" \t\n;&<>")
    readline.parse_and_bind("bind ^I rl_complete" if "libedit" in (readline.__doc__ or "")
                            else "tab: complete")
    try:
        readline.read_history_file(hist)
    except OSError:
        pass
    atexit.register(lambda: readline.write_history_file(hist))

def repl():
    buf = []
    while True:
        try:
            buf.append(input("... " if buf else "opsh> "))
        except EOFError:
            print()
            return
        except KeyboardInterrupt:
            print("^C")
            buf = []
            continue
        lines = to_lines("\n".join(buf))
        depth = sum((l.split()[0] in ("if", "for", "while")) -
                    (l.split()[0] in ("fi", "done")) for l in lines)
        if depth > 0:                                  # bloc ouvert : on continue
            continue
        history.append(" ; ".join(buf))
        buf = []
        run_lines_safe(lines)

def run_lines_safe(lines):
    try:
        run_lines(lines)
    except (SyntaxError, IndexError) as e:
        print(f"opsh: erreur: {e}", file=sys.stderr)

def main(argv):
    signal.signal(signal.SIGCHLD, on_sigchld)
    if len(argv) >= 3 and argv[1] == "-c":
        run_text(argv[2])
        sys.exit(last_status)
    if len(argv) >= 2:
        with open(argv[1], encoding="utf-8") as f:
            run_text(f.read())
        sys.exit(last_status)
    setup_readline()
    rc = os.path.expanduser("~/.opshrc")               # fichier de démarrage
    if os.path.exists(rc):
        with open(rc, encoding="utf-8") as f:
            run_text(f.read())
    print("opsh - UIR/ESIN  ('info' pour l'aide)")
    repl()

if __name__ == "__main__":
    main(sys.argv)