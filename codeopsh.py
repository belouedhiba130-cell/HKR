#!/usr/bin/env python3
# -- coding: utf-8 --
"""
opsh - Mini-shell en Python
UIR / ESIN - Projet Systèmes d'Exploitation

Utilisation :
    ./opsh.py                 mode interactif (REPL)
    ./opsh.py script.opsh     exécute un script (if / for / while)
    ./opsh.py -c "commande"   exécute une seule ligne
    (stdin non-terminal)      lit les commandes depuis l'entrée standard

Fonctionnalités :
  Jalon 1 : boucle REPL, découpage par '->', exécution via os.fork()/os.execvp()
  Jalon 2 : builtins renommés, alias, redirections  >  >>  <  2>  2>>  2>&1
  Jalon 3 : pipes '->', arrière-plan '&', signaux SIGINT / SIGCHLD / SIGTSTP
  Jalon 4 : variables  $VAR ${VAR} $? $! $$ $1.., export, affectation VAR=val
  Jalon 5 : substitution $(...) et ..., ~/.opshrc, historique, complétion TAB
  Jalon 6 : mode script (if/else/fi, for/done, while/done, break, continue),
            job control : jobs, fg, bg, wait, Ctrl+Z

Pas de dépendance externe : uniquement la bibliothèque standard (Unix/Linux/macOS).
"""

import atexit
import glob
import os
import re
import shlex
import signal
import sys

# =============================================================================
# 1. CONFIGURATION ET ÉTAT GLOBAL
# =============================================================================

PROMPT = "opsh> "
CONT_PROMPT = "... "          # invite de continuation (bloc if/for/while ouvert)
HISTORY_FILE = os.path.expanduser("~/.opsh_history")
RC_FILE = os.path.expanduser("~/.opshrc")

# Si STRICT_NAMES est vrai, les noms bash d'origine (cd, ls, cat...) sont refusés :
# seuls les noms renommés du sujet existent. Mettre OPSH_STRICT=0 pour les accepter.
STRICT_NAMES = os.environ.get("OPSH_STRICT", "1") != "0"

# Table bash -> opsh (sert aux messages d'erreur du mode strict)
BASH_NAMES = {
    "cd": "go", "exit": "quit", "pwd": "path", "echo": "say", "help": "info",
    "history": "past", "ls": "list", "cat": "show", "cp": "copy", "mv": "move",
    "rm": "del", "mkdir": "newdir", "touch": "newfile",
}

# Alias : nom opsh -> commande externe réelle (modifiable avec le builtin 'alias')
ALIASES = {
    "list": "ls", "show": "cat", "copy": "cp", "move": "mv",
    "del": "rm", "newdir": "mkdir", "newfile": "touch",
}

# Mots-clés du langage de script
OPENERS = {"if": "fi", "for": "done", "while": "done"}
CLOSERS = {"fi", "done"}
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

history = []                  # historique des commandes (builtin 'past')
last_status = 0               # $?
last_bg_pid = None            # $!
positional = ["opsh"]         # $0, $1, $2 ... (arguments du script)

interactive = False           # stdin est un terminal ?
job_control = False           # interactif ET propriétaire du terminal
shell_pgid = os.getpgrp()     # groupe de processus du shell

jobs = {}                     # table des jobs : id -> Job
notifications = []            # messages [n] Done / Stopped à afficher au prompt
_reaping = False              # protège reap_background() contre la ré-entrance


class OpshError(Exception):
    """Erreur de syntaxe ou d'utilisation (affichée proprement, sans traceback)."""


class BreakLoop(Exception):
    """Levée par le builtin 'break'."""


class ContinueLoop(Exception):
    """Levée par le builtin 'continue'."""


# =============================================================================
# 2. JOBS ET SIGNAUX (SIGCHLD, SIGINT, SIGTSTP)
# =============================================================================

class Job:
    """Un pipeline lancé par le shell = un job = un groupe de processus."""

    def _init_(self, pgid, pids, cmd):
        self.id = 0
        self.pgid = pgid
        self.pids = list(pids)       # PID encore vivants (non récoltés)
        self.last_pid = pids[-1]     # le statut du pipeline = celui du dernier étage
        self.cmd = cmd
        self.state = "Running"       # Running | Stopped | Done
        self.background = False
        self.status = 0


def add_job(job):
    job.id = max(jobs, default=0) + 1
    jobs[job.id] = job


def decode_status(st):
    """Convertit un statut de waitpid en code de retour façon shell."""
    if os.WIFEXITED(st):
        return os.WEXITSTATUS(st)
    if os.WIFSIGNALED(st):
        return 128 + os.WTERMSIG(st)
    return 0


def reap_background():
    """
    Récolte les processus d'arrière-plan terminés (évite les ZOMBIES).
    On n'attend QUE les PID des jobs en arrière-plan, avec WNOHANG :
    un waitpid(-1) volerait le statut des processus d'avant-plan.
    """
    global _reaping
    if _reaping:
        return
    _reaping = True
    try:
        for job in list(jobs.values()):
            if not job.background or job.state != "Running":
                continue
            for pid in list(job.pids):
                try:
                    r, st = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
                except ChildProcessError:
                    job.pids.remove(pid)
                    continue
                if r == 0:
                    continue                       # toujours en vie
                if os.WIFSTOPPED(st):              # ex : SIGTTIN (lit le terminal)
                    job.state = "Stopped"
                    job.background = False
                    notifications.append(f"[{job.id}]+  Stopped      {job.cmd}")
                    break
                job.pids.remove(pid)
                if pid == job.last_pid:
                    job.status = decode_status(st)
            if job.state == "Running" and not job.pids:
                job.state = "Done"
                notifications.append(f"[{job.id}]+  Done         {job.cmd}")
    finally:
        _reaping = False


def on_sigchld(signum, frame):
    """Handler SIGCHLD : un fils a changé d'état -> on récolte les jobs de fond."""
    reap_background()


def flush_notifications():
    """Affiche les messages de jobs terminés (appelé avant chaque prompt)."""
    while notifications:
        print(notifications.pop(0))
    for jid in [j for j, job in jobs.items() if job.state == "Done"]:
        del jobs[jid]


def signal_job(job, sig):
    """Envoie un signal à tout le groupe du job (ou à chaque PID sans job control)."""
    try:
        if job_control:
            os.killpg(job.pgid, sig)
        else:
            for pid in job.pids:
                os.kill(pid, sig)
    except ProcessLookupError:
        pass


def give_terminal(pgid):
    """Donne le terminal à un groupe de processus (job control uniquement)."""
    if job_control:
        try:
            os.tcsetpgrp(0, pgid)
        except OSError:
            pass


def wait_job(job):
    """
    Attend un job d'avant-plan.
    WUNTRACED : waitpid rend aussi la main si le job est STOPPÉ (Ctrl+Z).
    Retourne le code de retour du dernier processus du pipeline.
    """
    job.background = False
    job.state = "Running"
    interrupted = False
    for pid in list(job.pids):
        try:
            _, st = os.waitpid(pid, os.WUNTRACED)
        except ChildProcessError:
            job.pids.remove(pid)
            continue
        if os.WIFSTOPPED(st):
            job.state = "Stopped"
            # on consomme les notifications d'arrêt des autres étages
            for other in list(job.pids):
                if other == pid:
                    continue
                try:
                    r, st2 = os.waitpid(other, os.WNOHANG | os.WUNTRACED)
                except ChildProcessError:
                    job.pids.remove(other)
                    continue
                if r and not os.WIFSTOPPED(st2):
                    job.pids.remove(other)
                    if other == job.last_pid:
                        job.status = decode_status(st2)
            return 128 + os.WSTOPSIG(st)
        job.pids.remove(pid)
        if os.WIFSIGNALED(st) and os.WTERMSIG(st) == signal.SIGINT:
            interrupted = True
        if pid == job.last_pid:
            job.status = decode_status(st)
    job.state = "Done"
    if interrupted:
        print()
    return job.status


# =============================================================================
# 3. EXPANSION : variables, substitution de commandes
# =============================================================================

def special_var(name):
    """Valeur des variables spéciales ($? $! $$ $# $0..$9), sinon None."""
    if name == "?":
        return str(last_status)
    if name == "!":
        return "" if last_bg_pid is None else str(last_bg_pid)
    if name == "$":
        return str(os.getpid())
    if name == "#":
        return str(len(positional) - 1)
    if name.isdigit():
        k = int(name)
        return positional[k] if k < len(positional) else ""
    return None


def find_matching_paren(s, start):
    """Indice de la ')' qui ferme la '(' située à s[start] (gère guillemets/imbrication)."""
    depth, i, n = 0, start, len(s)
    in_s = in_d = False
    while i < n:
        c = s[i]
        if in_s:
            if c == "'":
                in_s = False
        elif in_d:
            if c == "\\":
                i += 1
            elif c == '"':
                in_d = False
        else:
            if c == "'":
                in_s = True
            elif c == '"':
                in_d = True
            elif c == "\\":
                i += 1
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    raise OpshError("'$(' non fermé")


def expand_dollar(s, i):
    """
    Expanse la construction qui commence par '$' à s[i].
    Retourne (valeur, nouvel_indice).
    """
    n = len(s)
    if i + 1 >= n:
        return "$", i + 1
    c = s[i + 1]
    if c == "(":                                   # $(commande)
        j = find_matching_paren(s, i + 1)
        return capture(s[i + 2:j]), j + 1
    if c == "{":                                   # ${VAR}
        j = s.find("}", i + 2)
        if j < 0:
            raise OpshError("'${' non fermé")
        name = s[i + 2:j]
        val = special_var(name)
        return (val if val is not None else os.environ.get(name, "")), j + 1
    if c in "?!$#" or c.isdigit():                 # $? $! $$ $# $1
        return special_var(c), i + 2
    m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", s[i + 1:])
    if m:                                          # $VAR
        return os.environ.get(m.group(0), ""), i + 1 + m.end()
    return "$", i + 1                              # '$' isolé : littéral


def capture(cmdline):
    """
    Substitution de commande : exécute cmdline dans un sous-shell (fork) dont la
    sortie standard est reliée à un pipe, puis retourne le texte lu (sans \\n final).
    """
    global interactive, job_control
    sys.stdout.flush()
    sys.stderr.flush()
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:                                   # --- sous-shell ---
        code = 1
        try:
            os.close(r)
            os.dup2(w, 1)
            os.close(w)
            for sig in (signal.SIGINT, signal.SIGCHLD, signal.SIGTSTP,
                        signal.SIGTTIN, signal.SIGTTOU, signal.SIGPIPE):
                signal.signal(sig, signal.SIG_DFL)
            interactive = job_control = False
            code = run_text(cmdline)
            sys.stdout.flush()
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 0
        except BaseException:
            code = 1
        finally:
            os._exit(code & 0xFF)
    os.close(w)                                    # --- shell parent ---
    chunks = []
    while True:
        data = os.read(r, 65536)
        if not data:
            break
        chunks.append(data)
    os.close(r)
    os.waitpid(pid, 0)
    return b"".join(chunks).decode(errors="replace").rstrip("\n")


# =============================================================================
# 4. ANALYSE : découpage en instructions, tokenizer, pipelines
# =============================================================================

def split_statements(line):
    """
    Coupe une ligne en instructions sur ';' et après '&' (hors guillemets,
    hors $(...) et ...). Supprime les commentaires '#'.
    """
    out, cur = [], []
    in_s = in_d = in_b = False
    depth, i, n = 0, 0, len(line)

    def flush():
        s = "".join(cur).strip()
        if s:
            out.append(s)
        cur.clear()

    while i < n:
        c = line[i]
        if in_s:
            cur.append(c)
            if c == "'":
                in_s = False
        elif in_d:
            cur.append(c)
            if c == "\\" and i + 1 < n:
                cur.append(line[i + 1])
                i += 1
            elif c == '"':
                in_d = False
        elif c == "\\" and i + 1 < n:
            cur.append(c)
            cur.append(line[i + 1])
            i += 1
        elif c == "'":
            in_s = True
            cur.append(c)
        elif c == '"':
            in_d = True
            cur.append(c)
        elif c == "`":
            in_b = not in_b
            cur.append(c)
        elif c == "$" and line.startswith("$(", i):
            depth += 1
            cur.append("$(")
            i += 1
        elif c == "(" and depth > 0:
            depth += 1
            cur.append(c)
        elif c == ")" and depth > 0:
            depth -= 1
            cur.append(c)
        elif c == "#" and depth == 0 and not in_b and (not cur or cur[-1].isspace()):
            break                                  # commentaire jusqu'en fin de ligne
        elif c == ";" and depth == 0 and not in_b:
            flush()
        elif (c == "&" and depth == 0 and not in_b
              and not (cur and cur[-1] == ">") and not line.startswith("&&", i)):
            cur.append("&")                        # '&' reste attaché à son instruction
            flush()
        else:
            cur.append(c)
        i += 1
    flush()
    return out


def first_word(stmt):
    parts = stmt.split(None, 1)
    return parts[0] if parts else ""


def normalize(stmts):
    """'then cmd' / 'do cmd' / 'else cmd' -> deux instructions séparées."""
    out = []
    for s in stmts:
        parts = s.split(None, 1)
        if len(parts) == 2 and parts[0] in ("then", "do", "else"):
            out.extend(parts)
        else:
            out.append(s)
    return out


def prepare(text):
    stmts = []
    for line in text.splitlines():
        stmts.extend(split_statements(line))
    return normalize(stmts)


def block_depth(stmts):
    """> 0 si un bloc if/for/while est encore ouvert (sert à l'invite '...')."""
    depth = 0
    for s in stmts:
        kw = first_word(s)
        if kw in OPENERS:
            depth += 1
        elif kw in CLOSERS:
            depth -= 1
    return depth


# Opérateurs reconnus hors guillemets (les plus longs d'abord)
OPERATORS = ["2>&1", "2>>", "2>", "->", ">>", ">", "<", "&&", "&", ";", "|"]


def match_operator(line, i, word_start):
    for op in OPERATORS:
        if line.startswith(op, i):
            if op[0] == "2" and not word_start:    # '2>' seulement en début de mot
                continue
            if op == "&&":
                raise OpshError("'&&' n'est pas supporté")
            if op == "|":
                raise OpshError("le pipe s'écrit '->' dans opsh")
            return op
    return None


def tokenize(line):
    """
    Découpe une instruction en jetons ("w", mot) ou ("op", opérateur), en
    appliquant au passage : guillemets, \\ , expansion $VAR / $(...) / ...,
    tilde ~ et jokers * ? [ ].
      - '...'  : rien n'est interprété
      - "..."  : variables et substitutions oui, pas de découpage en mots
    """
    tokens = []
    cur = []
    has = False            # le mot courant contient une partie quotée (mot vide possible)
    glob_ok = tilde = False
    i, n = 0, len(line)

    def flush():
        nonlocal cur, has, glob_ok, tilde
        if has or cur:
            word = "".join(cur)
            if tilde and word.startswith("~"):
                word = os.path.expanduser(word)
            if glob_ok:
                found = sorted(glob.glob(word))
                if found:
                    tokens.extend(("w", f) for f in found)
                else:
                    tokens.append(("w", word))
            else:
                tokens.append(("w", word))
        cur, has, glob_ok, tilde = [], False, False, False

    def add_unquoted(val):
        """Résultat d'une expansion hors guillemets : découpé en mots sur les blancs."""
        nonlocal has
        pieces = val.split()
        if not pieces:
            if val:
                flush()
            return
        if val[0].isspace():
            flush()
        for k, p in enumerate(pieces):
            if k > 0:
                flush()
            cur.append(p)
        if val[-1].isspace():
            flush()

    while i < n:
        c = line[i]
        if c in " \t\n":
            flush()
            i += 1
        elif c == "#" and not cur and not has:
            break
        elif c == "'":
            j = line.find("'", i + 1)
            if j < 0:
                raise OpshError("guillemet simple non fermé")
            cur.append(line[i + 1:j])
            has = True
            i = j + 1
        elif c == '"':
            i += 1
            buf = []
            while True:
                if i >= n:
                    raise OpshError("guillemet double non fermé")
                c = line[i]
                if c == '"':
                    i += 1
                    break
                if c == "\\" and i + 1 < n and line[i + 1] in '"\\$`':
                    buf.append(line[i + 1])
                    i += 2
                elif c == "$":
                    val, i = expand_dollar(line, i)
                    buf.append(val)
                elif c == "`":
                    j = line.find("`", i + 1)
                    if j < 0:
                        raise OpshError("backtick non fermé")
                    buf.append(capture(line[i + 1:j]))
                    i = j + 1
                else:
                    buf.append(c)
                    i += 1
            cur.append("".join(buf))
            has = True
        elif c == "\\":
            if i + 1 < n:
                cur.append(line[i + 1])
                has = True
            i += 2
        elif c == "$":
            val, i = expand_dollar(line, i)
            add_unquoted(val)
        elif c == "`":
            j = line.find("`", i + 1)
            if j < 0:
                raise OpshError("backtick non fermé")
            add_unquoted(capture(line[i + 1:j]))
            i = j + 1
        else:
            op = match_operator(line, i, word_start=(not cur and not has))
            if op:
                flush()
                tokens.append(("op", op))
                i += len(op)
            else:
                if c == "~" and not cur and not has:
                    tilde = True
                if c in "*?[":
                    glob_ok = True
                cur.append(c)
                i += 1
    flush()
    return tokens


REDIR_FD = {"<": 0, ">": 1, ">>": 1, "2>": 2, "2>>": 2}
REDIR_MODE = {"<": "r", ">": "w", ">>": "a", "2>": "w", "2>>": "a"}


def parse_stages(tokens):
    """
    Jetons -> liste d'étages [(argv, redirections)] séparés par '->'.
    Une redirection est (fd, mode, cible) avec mode 'r' / 'w' / 'a' / 'dup'.
    """
    stages, argv, redirs = [], [], []
    k = 0
    while k < len(tokens):
        kind, val = tokens[k]
        if kind == "w":
            argv.append(val)
            k += 1
        elif val == "->":
            if not argv:
                raise OpshError("commande manquante avant '->'")
            stages.append((argv, redirs))
            argv, redirs = [], []
            k += 1
        elif val in REDIR_FD:
            if k + 1 >= len(tokens) or tokens[k + 1][0] != "w":
                raise OpshError(f"nom de fichier attendu après '{val}'")
            redirs.append((REDIR_FD[val], REDIR_MODE[val], tokens[k + 1][1]))
            k += 2
        elif val == "2>&1":
            redirs.append((2, "dup", 1))
            k += 1
        else:
            raise OpshError(f"opérateur inattendu '{val}'")
    if not argv:
        raise OpshError("commande manquante" + (" après '->'" if stages else ""))
    stages.append((argv, redirs))
    return stages


# =============================================================================
# 5. REDIRECTIONS ET EXÉCUTION (fork / exec / wait, pipes)
# =============================================================================

def apply_redirs(redirs):
    """
    Applique les redirections avec dup2 : le descripteur 0/1/2 est remplacé par
    le fichier ouvert. Le programme lancé ensuite écrit "dans le terminal" sans
    savoir qu'il écrit en réalité dans un fichier.
    """
    for fd, kind, target in redirs:
        if kind == "dup":                          # 2>&1 : fd 2 devient copie du fd 1
            os.dup2(target, fd)
            continue
        flags = {
            "r": os.O_RDONLY,
            "w": os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            "a": os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        }[kind]
        f = os.open(target, flags, 0o644)
        if f != fd:
            os.dup2(f, fd)
            os.close(f)


def resolve(argv):
    """Applique les alias ; refuse les noms bash d'origine en mode strict."""
    name = argv[0]
    if STRICT_NAMES and name in BASH_NAMES and name not in ALIASES:
        raise OpshError(f"{name}: commande inconnue (dans opsh, utilisez '{BASH_NAMES[name]}')")
    seen = set()
    while argv[0] in ALIASES and argv[0] not in seen:
        seen.add(argv[0])
        argv = shlex.split(ALIASES[argv[0]]) + argv[1:]
    return argv


def child_main(argv, redirs, i, n, pipes, pgid, fg_tty, background):
    """
    Code exécuté dans le processus FILS (après fork). Ne retourne jamais :
    soit execvp remplace le programme, soit os._exit termine le fils.
    """
    try:
        # Groupe de processus propre au job + terminal pour l'avant-plan
        if job_control:
            os.setpgid(0, pgid)
            if fg_tty and pgid == 0:
                os.tcsetpgrp(0, os.getpid())
        # Les signaux ignorés par le shell sont remis par défaut chez le fils
        for sig in (signal.SIGINT, signal.SIGQUIT, signal.SIGTSTP, signal.SIGTTIN,
                    signal.SIGTTOU, signal.SIGCHLD, signal.SIGPIPE):
            signal.signal(sig, signal.SIG_DFL)
        # Branchement des pipes sur stdin / stdout
        if i > 0:
            os.dup2(pipes[i - 1][0], 0)
        elif background and not any(r[0] == 0 for r in redirs):
            os.dup2(os.open(os.devnull, os.O_RDONLY), 0)   # un job de fond ne lit pas le terminal
        if i < n - 1:
            os.dup2(pipes[i][1], 1)
        for r, w in pipes:                         # le fils ferme toutes ses copies
            os.close(r)
            os.close(w)
        try:
            apply_redirs(redirs)                   # '>' et '<' priment sur les pipes
        except OSError as e:
            print(f"opsh: {e.filename}: {e.strerror}", file=sys.stderr)
            os._exit(1)
        # Builtin dans un pipeline : exécuté dans ce fils
        if argv[0] in BUILTINS:
            try:
                rc = BUILTINS[argv[0]](argv[1:]) or 0
            except SystemExit as e:
                rc = e.code if isinstance(e.code, int) else 0
            except (BreakLoop, ContinueLoop):
                rc = 0
            sys.stdout.flush()
            sys.stderr.flush()
            os._exit(rc & 0xFF)
        # Programme externe : exec remplace complètement ce processus
        try:
            os.execvp(argv[0], argv)
        except FileNotFoundError:
            print(f"opsh: {argv[0]}: commande introuvable", file=sys.stderr)
            os._exit(127)
        except OSError as e:
            print(f"opsh: {argv[0]}: {e.strerror}", file=sys.stderr)
            os._exit(126)
    except BaseException as e:
        try:
            print(f"opsh: erreur interne: {e}", file=sys.stderr)
        finally:
            os._exit(1)
    os._exit(1)


def run_builtin_in_shell(argv, redirs):
    """
    Builtin seul, au premier plan : exécuté DANS le shell (pas de fork), sinon
    'go' changerait le répertoire d'un fils qui meurt aussitôt.
    Les redirections sont faites en sauvegardant puis restaurant les fd.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    saved = {}
    try:
        for fd in {r[0] for r in redirs}:
            saved[fd] = os.dup(fd)                 # sauvegarde du fd d'origine
        try:
            apply_redirs(redirs)
        except OSError as e:
            print(f"opsh: {e.filename}: {e.strerror}", file=sys.stderr)
            return 1
        return BUILTINS[argv[0]](argv[1:]) or 0
    finally:
        sys.stdout.flush()
        sys.stderr.flush()
        for fd, s in saved.items():                # restauration
            os.dup2(s, fd)
            os.close(s)


def launch(stages, background, text):
    """Crée un pipe entre chaque étage, fork un fils par étage, puis attend."""
    global last_bg_pid
    n = len(stages)
    pipes = [os.pipe() for _ in range(n - 1)]      # pipe = tampon du noyau (IPC)
    pids, pgid = [], 0
    fg_tty = job_control and not background
    sys.stdout.flush()
    sys.stderr.flush()
    try:
        for i, (argv, redirs) in enumerate(stages):
            pid = os.fork()
            if pid == 0:
                child_main(argv, redirs, i, n, pipes, pgid, fg_tty, background)
            # --- parent : on place aussi le fils dans son groupe (évite une course)
            if pgid == 0:
                pgid = pid
            if job_control:
                try:
                    os.setpgid(pid, pgid)
                except OSError:
                    pass
                if fg_tty and i == 0:
                    give_terminal(pgid)
            pids.append(pid)
    except OSError as e:
        print(f"opsh: fork: {e.strerror}", file=sys.stderr)
        return 1
    finally:
        for r, w in pipes:                         # le parent ferme ses copies des pipes,
            os.close(r)                            # sinon le lecteur ne verrait jamais EOF
            os.close(w)

    job = Job(pgid, pids, text)

    if background:                                 # --- arrière-plan : on n'attend pas
        job.background = True
        add_job(job)
        last_bg_pid = pids[-1]
        if interactive:
            print(f"[{job.id}] {pids[-1]}")
        reap_background()                          # au cas où il serait déjà fini
        return 0

    try:                                           # --- avant-plan : on attend
        status = wait_job(job)
    finally:
        give_terminal(shell_pgid)                  # le shell reprend le terminal
    if job.state == "Stopped":                     # Ctrl+Z
        add_job(job)
        print(f"\n[{job.id}]+  Stopped      {job.cmd}")
    return status


def run_pipeline(stages, background, text):
    resolved = []
    for argv, redirs in stages:
        try:
            resolved.append((resolve(argv), redirs))
        except OpshError as e:
            print(f"opsh: {e}", file=sys.stderr)
            return 127
    if len(resolved) == 1 and not background and resolved[0][0][0] in BUILTINS:
        return run_builtin_in_shell(*resolved[0])
    return launch(resolved, background, text)


def run_simple(stmt):
    """Exécute une instruction simple (commande, pipeline, affectation)."""
    global last_status
    try:
        tokens = tokenize(stmt)
        if not tokens:
            return last_status                     # ligne vide / commentaire
        background = False
        if tokens[-1] == ("op", "&"):
            background = True
            tokens = tokens[:-1]
            if not tokens:
                raise OpshError("commande manquante avant '&'")
        if len(tokens) == 1 and tokens[0][0] == "w" and ASSIGN_RE.match(tokens[0][1]):
            name, value = tokens[0][1].split("=", 1)       # VAR=valeur
            os.environ[name] = value
            status = 0
        else:
            stages = parse_stages(tokens)
            status = run_pipeline(stages, background, stmt.rstrip("&").strip())
    except OpshError as e:
        print(f"opsh: erreur de syntaxe: {e}", file=sys.stderr)
        status = 2
    last_status = status
    return status


# =============================================================================
# 6. LANGAGE DE SCRIPT : if / for / while
# =============================================================================

def find_end(stmts, i):
    """Indice du 'fi' / 'done' qui ferme le bloc ouvert à stmts[i] (gère l'imbrication)."""
    stack = []
    for k in range(i, len(stmts)):
        kw = first_word(stmts[k])
        if kw in OPENERS:
            stack.append(OPENERS[kw])
        elif kw in CLOSERS:
            if not stack or stack.pop() != kw:
                raise OpshError(f"'{kw}' inattendu")
            if not stack:
                return k
    raise OpshError(f"bloc '{first_word(stmts[i])}' non terminé")


def run_statements(stmts):
    status = 0
    i = 0
    while i < len(stmts):
        s = stmts[i]
        kw = first_word(s)
        if kw in OPENERS:
            j = find_end(stmts, i)
            block = stmts[i:j + 1]
            if kw == "if":
                status = run_if(block)
            elif kw == "for":
                status = run_for(block)
            else:
                status = run_while(block)
            i = j + 1
        elif kw in ("then", "else", "fi", "do", "done"):
            raise OpshError(f"'{kw}' inattendu")
        else:
            status = run_simple(s)
            i += 1
    return status


def run_if(block):
    """if CMD ; then ... [else ...] ; fi  -- vrai si CMD retourne 0."""
    cond = block[0][2:].strip()
    if not cond:
        raise OpshError("condition manquante après 'if'")
    if len(block) < 3 or block[1] != "then":
        raise OpshError("'then' attendu")
    inner = block[2:-1]
    depth, else_idx = 0, None
    for k, s in enumerate(inner):                  # 'else' du niveau courant seulement
        kw = first_word(s)
        if kw in OPENERS:
            depth += 1
        elif kw in CLOSERS:
            depth -= 1
        elif kw == "else" and depth == 0:
            else_idx = k
            break
    then_part = inner if else_idx is None else inner[:else_idx]
    else_part = [] if else_idx is None else inner[else_idx + 1:]
    if run_simple(cond) == 0:
        return run_statements(then_part)
    return run_statements(else_part) if else_part else 0


def run_for(block):
    """for VAR in a b c ; do ... ; done  (la liste est expansée : $VAR, *.txt, $(...))"""
    tokens = tokenize(block[0])
    if any(k == "op" for k, _ in tokens):
        raise OpshError("opérateur inattendu dans 'for'")
    words = [v for _, v in tokens]
    if len(words) < 3 or words[2] != "in":
        raise OpshError("syntaxe : for VAR in mots... ; do ... ; done")
    if len(block) < 3 or block[1] != "do":
        raise OpshError("'do' attendu")
    var, items, body = words[1], words[3:], block[2:-1]
    status = 0
    for item in items:
        os.environ[var] = item
        try:
            status = run_statements(body)
        except BreakLoop:
            break
        except ContinueLoop:
            continue
    return status


def run_while(block):
    """while CMD ; do ... ; done  -- tant que CMD retourne 0."""
    cond = block[0][5:].strip()
    if not cond:
        raise OpshError("condition manquante après 'while'")
    if len(block) < 3 or block[1] != "do":
        raise OpshError("'do' attendu")
    body = block[2:-1]
    status = 0
    while run_simple(cond) == 0:
        try:
            status = run_statements(body)
        except BreakLoop:
            break
        except ContinueLoop:
            continue
    return status


def run_text(text):
    """Exécute un texte complet (script, option -c, .opshrc, sous-shell)."""
    global last_status
    try:
        return run_statements(prepare(text))
    except OpshError as e:
        print(f"opsh: erreur: {e}", file=sys.stderr)
        last_status = 2
    except (BreakLoop, ContinueLoop):
        print("opsh: 'break'/'continue' hors d'une boucle", file=sys.stderr)
        last_status = 1
    return last_status


# =============================================================================
# 7. BUILTINS (s'exécutent dans le processus du shell)
# =============================================================================

HELP_TEXT = """
============== OPSH : AIDE ==============

BUILTINS
  go [dir]          changer de répertoire (go - : précédent)   [cd]
  quit [code]       quitter le shell                            [exit]
  path              afficher le répertoire courant              [pwd]
  say [-n] texte    afficher du texte                           [echo]
  info              cette aide                                  [help]
  past              historique des commandes                    [history]
  osinfo            informations sur le cours
  export V=val      définir une variable d'environnement
  unset V           supprimer une variable
  alias n=cmd       définir un alias (sans argument : liste)
  jobs / fg / bg    gestion des tâches   (fg [%n], bg [%n])
  wait              attendre les tâches d'arrière-plan
  break / continue  dans les boucles for/while

ALIAS (commande externe)
  list=ls  show=cat  copy=cp  move=mv  del=rm  newdir=mkdir  newfile=touch

OPÉRATEURS
  cmd1 -> cmd2      pipe (au lieu de |)
  >  >>  <          redirections sortie / ajout / entrée
  2>  2>>  2>&1     redirections de stderr
  cmd &             arrière-plan          cmd1 ; cmd2   séquence

VARIABLES ET SUBSTITUTION
  $VAR  ${VAR}  $?  $!  $$  $#  $1..$9      VAR=valeur
  $(cmd)  cmd     remplacés par la sortie de cmd
  ~  * ? [..]       tilde et jokers

SCRIPT
  if cmd; then ...; else ...; fi
  for x in a b c; do ...; done
  while cmd; do ...; done
  Raccourcis : Ctrl+C interrompt la commande, Ctrl+Z la suspend, TAB complète.
=========================================
"""


def b_go(args):
    target = args[0] if args else os.environ.get("HOME", "/")
    if target == "-":
        target = os.environ.get("OLDPWD")
        if not target:
            print("go: OLDPWD non défini", file=sys.stderr)
            return 1
        print(target)
    try:
        old = os.getcwd()
    except OSError:
        old = None
    try:
        os.chdir(target)
    except OSError as e:
        print(f"go: {target}: {e.strerror}", file=sys.stderr)
        return 1
    if old:
        os.environ["OLDPWD"] = old
    os.environ["PWD"] = os.getcwd()
    return 0


def b_quit(args):
    try:
        code = int(args[0]) if args else last_status
    except ValueError:
        print("quit: argument numérique requis", file=sys.stderr)
        return 2
    raise SystemExit(code & 0xFF)


def b_path(args):
    print(os.getcwd())
    return 0


def b_say(args):
    newline = True
    if args and args[0] == "-n":
        newline, args = False, args[1:]
    print(" ".join(args), end="\n" if newline else "")
    return 0


def b_info(args):
    print(HELP_TEXT)
    return 0


def b_past(args):
    for k, item in enumerate(history, 1):
        print(f"{k:4}  {item}")
    return 0


def b_osinfo(args):
    print("Systèmes d’Exploitation –- UIR/ESIN")
    return 0


def b_export(args):
    if not args:
        for k in sorted(os.environ):
            print(f"export {k}={shlex.quote(os.environ[k])}")
        return 0
    for a in args:
        name, sep, value = a.partition("=")
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            print(f"export: '{a}': nom de variable invalide", file=sys.stderr)
            return 1
        if sep:
            os.environ[name] = value
        else:
            os.environ.setdefault(name, "")
    return 0


def b_unset(args):
    for a in args:
        os.environ.pop(a, None)
    return 0


def b_alias(args):
    if not args:
        for k in sorted(ALIASES):
            print(f"alias {k}='{ALIASES[k]}'")
        return 0
    for a in args:
        name, sep, value = a.partition("=")
        if not sep:
            print(f"alias {name}='{ALIASES[name]}'" if name in ALIASES
                  else f"alias: {name}: introuvable")
        else:
            ALIASES[name] = value
    return 0


def find_job(name, args, stopped_first=False):
    if args:
        try:
            jid = int(args[0].lstrip("%"))
        except ValueError:
            print(f"{name}: {args[0]}: identifiant invalide", file=sys.stderr)
            return None
        job = jobs.get(jid)
        if job is None or job.state == "Done":
            print(f"{name}: {args[0]}: tâche inexistante", file=sys.stderr)
            return None
        return job
    live = [j for j in jobs.values() if j.state != "Done"]
    if stopped_first:
        live = [j for j in live if j.state == "Stopped"] or live
    if not live:
        print(f"{name}: aucune tâche", file=sys.stderr)
        return None
    return max(live, key=lambda j: j.id)


def b_jobs(args):
    reap_background()
    flush_notifications()
    for jid in sorted(jobs):
        job = jobs[jid]
        mark = "+" if jid == max(jobs) else " "
        suffix = " &" if job.state == "Running" else ""
        print(f"[{jid}]{mark}  {job.state:<12}{job.cmd}{suffix}")
    return 0


def b_fg(args):
    """Ramène un job au premier plan : donne le terminal, SIGCONT, puis waitpid."""
    job = find_job("fg", args, stopped_first=True)
    if job is None:
        return 1
    job.background = False
    print(job.cmd)
    give_terminal(job.pgid)
    signal_job(job, signal.SIGCONT)
    try:
        status = wait_job(job)
    finally:
        give_terminal(shell_pgid)
    if job.state == "Done":
        jobs.pop(job.id, None)
    else:
        print(f"\n[{job.id}]+  Stopped      {job.cmd}")
    return status


def b_bg(args):
    """Relance un job stoppé en arrière-plan (SIGCONT)."""
    job = find_job("bg", args, stopped_first=True)
    if job is None:
        return 1
    job.state = "Running"
    job.background = True
    signal_job(job, signal.SIGCONT)
    print(f"[{job.id}]+ {job.cmd} &")
    return 0


def b_wait(args):
    status = 0
    for job in [j for j in jobs.values() if j.state == "Running"]:
        status = wait_job(job)
        if job.state == "Done":
            jobs.pop(job.id, None)
    return status


def b_break(args):
    raise BreakLoop()


def b_continue(args):
    raise ContinueLoop()


BUILTINS = {
    "go": b_go, "quit": b_quit, "path": b_path, "say": b_say, "info": b_info,
    "past": b_past, "osinfo": b_osinfo, "export": b_export, "unset": b_unset,
    "alias": b_alias, "jobs": b_jobs, "fg": b_fg, "bg": b_bg, "wait": b_wait,
    "break": b_break, "continue": b_continue,
}


# =============================================================================
# 8. COMPLÉTION, HISTORIQUE, REPL
# =============================================================================

_path_cache = None


def command_names():
    """Noms complétables en début de commande : builtins, alias, mots-clés, PATH."""
    global _path_cache
    if _path_cache is None:
        names = set()
        for d in os.environ.get("PATH", "").split(":"):
            try:
                for f in os.listdir(d):
                    if os.access(os.path.join(d, f), os.X_OK):
                        names.add(f)
            except OSError:
                pass
        if STRICT_NAMES:
            names -= set(BASH_NAMES)
        _path_cache = names
    return sorted(_path_cache | set(BUILTINS) | set(ALIASES) | set(OPENERS)
                  | {"then", "else", "do", "fi", "done"})


def completer(text, state):
    import readline
    before = readline.get_line_buffer()[:readline.get_begidx()]
    if re.search(r"(^|->|;|&)\s*$", before):       # début de commande
        matches = [c for c in command_names() if c.startswith(text)]
    else:                                          # nom de fichier
        matches = []
        for p in glob.glob(os.path.expanduser(text) + "*"):
            matches.append(p + "/" if os.path.isdir(p) else p)
        matches.sort()
    return matches[state] if state < len(matches) else None


def setup_readline():
    try:
        import readline
    except ImportError:
        return
    readline.set_completer(completer)
    readline.set_completer_delims(" \t\n;&<>")
    if "libedit" in (readline._doc_ or ""):      # macOS
        readline.parse_and_bind("bind ^I rl_complete")
    else:
        readline.parse_and_bind("tab: complete")
    try:
        readline.read_history_file(HISTORY_FILE)
        for k in range(1, readline.get_history_length() + 1):
            item = readline.get_history_item(k)
            if item:
                history.append(item)
    except (OSError, AttributeError):
        pass
    readline.set_history_length(1000)

    def save():
        try:
            readline.write_history_file(HISTORY_FILE)
        except OSError:
            pass
    atexit.register(save)


def load_rc():
    """Exécute ~/.opshrc au démarrage (exports, alias, affectations...)."""
    try:
        with open(RC_FILE, encoding="utf-8") as f:
            run_text(f.read())
    except FileNotFoundError:
        pass
    except OSError as e:
        print(f"opsh: {RC_FILE}: {e.strerror}", file=sys.stderr)


def repl():
    """Boucle principale : prompt -> lecture -> exécution."""
    global last_status
    buffer = []
    while True:
        reap_background()
        flush_notifications()
        try:
            line = input(CONT_PROMPT if buffer else PROMPT)
        except EOFError:                           # Ctrl+D
            print()
            return
        except KeyboardInterrupt:                  # Ctrl+C au prompt : le shell survit
            print("^C")
            buffer = []
            last_status = 130
            continue
        if not buffer and not line.strip():
            continue
        buffer.append(line)
        try:
            stmts = prepare("\n".join(buffer))
            if block_depth(stmts) > 0:             # bloc ouvert : on continue la saisie
                continue
        except OpshError as e:
            print(f"opsh: erreur: {e}", file=sys.stderr)
            buffer = []
            continue
        history.append(" ; ".join(b.strip() for b in buffer))
        buffer = []
        try:
            run_statements(stmts)
        except OpshError as e:
            print(f"opsh: erreur: {e}", file=sys.stderr)
            last_status = 2
        except (BreakLoop, ContinueLoop):
            print("opsh: 'break'/'continue' hors d'une boucle", file=sys.stderr)
        except KeyboardInterrupt:
            print()
            last_status = 130


# =============================================================================
# 9. POINT D'ENTRÉE
# =============================================================================

def main(argv):
    global interactive, job_control, positional, shell_pgid

    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    signal.signal(signal.SIGCHLD, on_sigchld)      # jalon 3 : récolte des fils

    # opsh -c "commande"
    if len(argv) >= 3 and argv[1] == "-c":
        positional = [argv[0]] + argv[3:]
        sys.exit(run_text(argv[2]))

    # opsh script.opsh [arguments]
    if len(argv) >= 2 and not argv[1].startswith("-"):
        try:
            with open(argv[1], encoding="utf-8") as f:
                text = f.read()
        except OSError as e:
            print(f"opsh: {argv[1]}: {e.strerror}", file=sys.stderr)
            sys.exit(127)
        positional = [argv[1]] + argv[2:]
        sys.exit(run_text(text))

    # commandes lues depuis un pipe / un fichier redirigé
    interactive = sys.stdin.isatty()
    if not interactive:
        sys.exit(run_text(sys.stdin.read()))

    # mode interactif
    shell_pgid = os.getpgrp()
    try:
        job_control = os.tcgetpgrp(0) == shell_pgid
    except OSError:
        job_control = False
    if job_control:
        # Le shell ne doit être ni stoppé ni tué par ces signaux ; les fils les
        # remettent par défaut. SIGINT reste géré : KeyboardInterrupt au prompt.
        for sig in (signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU):
            signal.signal(sig, signal.SIG_IGN)

    setup_readline()
    load_rc()
    print("opsh - Python Mini Shell - UIR/ESIN   ('info' pour l'aide)")
    try:
        repl()
    except SystemExit:
        raise
    sys.exit(last_status)


if _name_ == "_main_":
    main(sys.argv)