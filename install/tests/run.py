"""Run the installer tests: every test_*.py module in its own process, a few at a time (each test boots its own server).

    python install/tests/run.py              # dash, like a real `curl | sh`
    python install/tests/run.py --coverage   # bash -x traces, then the statement coverage of install.sh
    python install/tests/run.py test_update  # some modules only
"""
import concurrent.futures, glob, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
JOBS = int(os.environ.get("INSTALL_TEST_JOBS", "3"))


def run(module):
    p = subprocess.run([sys.executable, "-m", "unittest", module], cwd=HERE, capture_output=True, text=True)
    return module, p.returncode, p.stderr


def main(argv):
    coverage = "--coverage" in argv
    modules = [a for a in argv if not a.startswith("--")] or sorted(os.path.basename(p)[:-3] for p in glob.glob(os.path.join(HERE, "test_*.py")))
    if coverage:
        os.environ["INSTALL_COVERAGE"] = "1"
        trace = os.path.join(HERE, ".coverage", "trace")
        if os.path.exists(trace):
            os.remove(trace)
    subprocess.run(["docker", "build", "-q", "-t", "helm-install-test", HERE], check=True, capture_output=True)
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
        for module, rc, err in pool.map(run, modules):
            tail = err.strip().splitlines()[-1] if err.strip() else ""
            print(f"{'ok  ' if rc == 0 else 'FAIL'} {module}: {tail}")
            if rc:
                failed += 1
                print(err[-6000:])
    if coverage:
        subprocess.run([sys.executable, os.path.join(HERE, "coverage.py")])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
