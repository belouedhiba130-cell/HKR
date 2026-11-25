
import os
import sys
import shlex
import signal
import subprocess
import re

# ==========================================
# OPSH - PYTHON MINI SHELL
# UIR / ESIN - Operating Systems Project
# ==========================================

history = []
last_status = 0
last_background_pid = None

# Built-in commands
BUILTINS = {
    "go": "cd",
    "quit": "exit",
    "path": "pwd",
    "say": "echo",
    "info": "help",
    "past": "history"
}

# Command aliases
ALIASES = {
    "list": "ls",
    "show": "cat",
    "copy": "cp",
    "move": "mv",
    "del": "rm",
    "newdir": "mkdir",
    "newfile": "touch"
}


def expand_variables(command):
    global last_status, last_background_pid

    command = command.replace("$?", str(last_status))

    if last_background_pid is not None:
        command = command.replace("$!", str(last_background_pid))

    pattern = r"\$\{([^}]+)\}|\$([A-Za-z_][A-Za-z0-9_]*)"

    command = re.sub(
        pattern,
        lambda m: os.environ.get(m.group(1) or m.group(2), ""),
        command
    )

    return command


def show_help():
    print("""
========== OPSH HELP ==========

BUILT-IN COMMANDS:
  go [directory]     Change directory
  quit               Exit shell
  path               Show current directory
  say [text]         Display text
  info               Show help
  past               Show command history
  osinfo             Show UIR information
  export VAR=value   Set environment variable

ALIASES:
  list               ls
  show               cat
  copy               cp
  move               mv
  del                rm
  newdir             mkdir
  newfile            touch

OPERATORS:
  >                  Output redirection
  >>                 Append redirection
  <                  Input redirection
  ->                 Pipe
  &                  Background execution

VARIABLES:
  $VAR, ${VAR}, $?, $!

===============================
""")


def execute_builtin(args):
    global last_status

    name = args[0]
    params = args[1:]

    if name == "go":
        directory = params[0] if params else os.path.expanduser("~")

        try:
            os.chdir(directory)
            return 0
        except OSError as error:
            print(f"go: {error}", file=sys.stderr)
            return 1

    elif name == "quit":
        sys.exit(0)

    elif name == "path":
        print(os.getcwd())
        return 0

    elif name == "say":
        print(" ".join(params))
        return 0

    elif name == "info":
        show_help()
        return 0

    elif name == "past":
        for index, item in enumerate(history, 1):
            print(f"{index}: {item}")
        return 0

    elif name == "osinfo":
        print("Systèmes d'Exploitation -- UIR/ESIN")
        return 0

    return None


def parse_redirections(command):
    args = shlex.split(command)

    input_file = None
    output_file = None
    append = False
    clean_args = []

    i = 0

    while i < len(args):

        if args[i] == "<":
            if i + 1 >= len(args):
                raise ValueError("Missing input filename")

            input_file = args[i + 1]
            i += 2

        elif args[i] == ">":
            if i + 1 >= len(args):
                raise ValueError("Missing output filename")

            output_file = args[i + 1]
            append = False
            i += 2

        elif args[i] == ">>":
            if i + 1 >= len(args):
                raise ValueError("Missing output filename")

            output_file = args[i + 1]
            append = True
            i += 2

        else:
            clean_args.append(args[i])
            i += 1

    return clean_args, input_file, output_file, append


def execute_command(command, background=False):
    global last_background_pid

    if not command.strip():
        return 0

    stdin = None
    stdout = None

    try:
        command = expand_variables(command)

        args, input_file, output_file, append = parse_redirections(command)

        if not args:
            return 0

        # Convert aliases
        args[0] = ALIASES.get(args[0], args[0])

        # Convert custom builtins
        if args[0] in BUILTINS.values():
            for alias, original in BUILTINS.items():
                if args[0] == original:
                    args[0] = alias
                    break

        # Execute builtins
        if args[0] in BUILTINS or args[0] == "osinfo":

            if input_file or output_file or background:
                print("Redirection/background for builtins is not supported.")
                return 1

            return execute_builtin(args)

        # Input redirection
        if input_file:
            stdin = open(input_file, "r")

        # Output redirection
        if output_file:
            mode = "a" if append else "w"
            stdout = open(output_file, mode)

        # Execute external command
        process = subprocess.Popen(
            args,
            stdin=stdin,
            stdout=stdout,
            start_new_session=background
        )

        if background:
            last_background_pid = process.pid
            print(f"[Background PID: {process.pid}]")
            return 0

        return process.wait()

    except FileNotFoundError:
        print(f"Command or file not found: {command}")
        return 127

    except PermissionError:
        print("Permission denied.")
        return 126

    except ValueError as error:
        print(f"Syntax error: {error}")
        return 2

    except Exception as error:
        print(f"Execution error: {error}")
        return 1

    finally:
        if stdin:
            stdin.close()

        if stdout:
            stdout.close()


def execute_pipeline(command):
    commands = command.split("->")

    if len(commands) < 2:
        return execute_command(command)

    processes = []
    previous_pipe = None

    try:
        for index, cmd in enumerate(commands):

            args = shlex.split(expand_variables(cmd.strip()))

            if not args:
                print("Invalid pipeline.")
                return 1

            args[0] = ALIASES.get(args[0], args[0])

            if args[0] in BUILTINS:
                print("Builtins are not supported inside pipelines.")
                return 1

            process = subprocess.Popen(
                args,
                stdin=previous_pipe,
                stdout=subprocess.PIPE if index < len(commands) - 1 else None
            )

            if previous_pipe:
                previous_pipe.close()

            previous_pipe = process.stdout
            processes.append(process)

        return processes[-1].wait()

    except Exception as error:
        print(f"Pipeline error: {error}")
        return 1

    finally:
        for process in processes:
            if process.poll() is None:
                process.wait()


def execute_export(command):
    parts = command.split(maxsplit=1)

    if len(parts) < 2 or "=" not in parts[1]:
        print("Usage: export VARIABLE=value")
        return 1

    name, value = parts[1].split("=", 1)

    name = name.strip()
    value = value.strip().strip("'\"")

    if not name:
        print("Invalid variable name.")
        return 1

    os.environ[name] = value

    return 0


def main():
    global last_status

    print("======================================")
    print("       OPSH - Python Mini Shell")
    print("              UIR / ESIN")
    print("======================================")
    print("Type 'info' for available commands.")
    print()

    while True:

        try:
            command = input(
                f"opsh:{os.getcwd()}> "
            ).strip()

            if not command:
                continue

            history.append(command)

            # Export variables
            if command.startswith("export "):
                last_status = execute_export(command)
                continue

            # Background execution
            background = command.endswith("&")

            if background:
                command = command[:-1].strip()

            # Execute pipeline
            if "->" in command:
                if background:
                    print("Background pipelines are not supported.")
                    last_status = 1
                else:
                    last_status = execute_pipeline(command)

            else:
                last_status = execute_command(
                    command,
                    background
                )

        except KeyboardInterrupt:
            print("\nUse 'quit' to exit.")

        except EOFError:
            print("\nExiting OPSH.")
            break

        except Exception as error:
            print(f"Unexpected error: {error}")


if __name__ == "__main__":
    main()
