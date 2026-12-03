"""Statement coverage of install.sh from the `bash -x` traces the harness collects (INSTALL_COVERAGE=1).

A statement is a logical line: lines joined by a trailing `\\`, `|`, `&&` or `||` count as one, and it is
covered when bash traced any of them (bash reports a continued command on its last line).
Not statements: blank lines, comments, heredoc bodies, function headers, lone `fi`/`done`/`esac`/`;;`/`else`/`then`/`do`/`{`/`}`,
and case patterns with no command after them. The auto-update script written by a heredoc runs on the server, not in
the installer: test_update.py covers it by behaviour.

    python coverage.py [trace]   -> missing statements, then "install.sh: N/M statements (P%)"
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "install.sh")
TRACE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, ".coverage", "trace")

NOT_A_STATEMENT = re.compile(r"""^\s*(
      \#.*                                   # comment
    | (\}|fi|done|esac|;;|else|then|do|\{)\s*(\#.*)?   # block punctuation
    | [A-Za-z_][A-Za-z0-9_]*\(\)\s*\{\s*     # function header
    | [^()#]*\)\s*(;;)?\s*                   # case pattern with no command
    )$""", re.X)
HEREDOC = re.compile(r"<<(-?)\s*(['\"]?)([A-Za-z_]+)\2")
CONTINUED = re.compile(r"(\\|\||&&|\|\|)\s*$")


def statements(lines):
    """[(first, last, text)] with 1-based line numbers."""
    out, i, n = [], 0, len(lines)
    while i < n:
        line = lines[i]
        if not line.strip() or NOT_A_STATEMENT.match(line):
            i += 1
            continue
        first = i
        heredocs = []
        while True:
            heredocs += [(m.group(1) == "-", m.group(3)) for m in HEREDOC.finditer(lines[i]) if "<<<" not in lines[i]]
            if CONTINUED.search(lines[i].split(" #")[0]) and i + 1 < n:
                i += 1
                continue
            break
        out.append((first + 1, i + 1, line.strip()))
        i += 1
        for strip, word in heredocs:  # skip the bodies
            while i < n and (lines[i].strip() if strip else lines[i].rstrip("\n")) != word:
                i += 1
            i += 1
    return out


def main():
    with open(SCRIPT) as f:
        lines = f.read().splitlines()
    traced = set()
    if os.path.exists(TRACE):
        with open(TRACE) as f:
            traced = {int(l) for l in f if l.strip().isdigit()}
    stmts = statements(lines)
    missing = [(a, b, t) for a, b, t in stmts if not any(l in traced for l in range(a, b + 1))]
    for a, b, t in missing:
        print(f"{a:5}{'-' + str(b) if b != a else '':6} {t[:110]}")
    covered = len(stmts) - len(missing)
    print(f"install.sh: {covered}/{len(stmts)} statements ({100 * covered / max(1, len(stmts)):.1f}%)")
    return 0 if not missing else 1


if __name__ == "__main__":
    sys.exit(main())
