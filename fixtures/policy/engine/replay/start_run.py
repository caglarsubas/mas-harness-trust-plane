"""The one run, from the unpacked folder: checks everything that can be checked first, then plays the set once.

python3.12 -I -B start_run.py --tree DIR --site DIR --set DIR --engine FILE --expect FILE --results NEW_DIR
python3.12 -I -B start_run.py --tree DIR --site DIR --set DIR --engine FILE --expect FILE --checks-only NEW_DIR

Start it where nothing but loopback can be reached. In this order, and it stops at the first miss, before any engine starts:
  10  the digests of the set, the adapter files, the engine or of all the code that decides differ from --expect, or the
      engine file is for another system
  11  this process can reach more than loopback
  12  the runner's own tests against the stand-in program fail on this machine
  13  Linux only: a name lookup, a datagram or a connection to the outside, each tried on purpose, is not counted
  15  the folder for the results stands already; nothing was looked at and nothing written, and what lies there is another
      start's
With --checks-only it ends here with 14 if nothing was missed: no engine was started and there is no result. Its files are
checks-machine.json and checks-stand-in-tests.txt, so that nobody takes them for those of a run.
With --results the engine file is then copied to a private folder, started from there by the runner, and the copy is removed.
The end code is then the runner's: 0 every case passed with every finer line, 4 every case passed but not every finer
line, 1 some case did not pass, 2 the runner refused. 3: an error that nobody foresaw, here or in the runner, also a
package that cannot be loaded; what was finished stands in verdicts-running.txt. 0, 1 and 4 are whole runs. 2 and 3 can
also come after the last case: if verdicts-running.txt says RUN HAS ENDED, record.json is whole and counts.
"""
import argparse
import contextlib
import hashlib
import io
import ipaddress
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

ONLY_CHECKED, STANDS_ALREADY = 14, 15
QUESTION = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x07invalid\x00\x00\x01\x00\x01"


class Stop(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def compare(runner, vectors, options):
    expected = json.loads(options.expect.read_text(encoding="ascii"))
    try:
        digest, system, _ = runner.require_known_engine(options.engine)
        found = runner.digests(vectors.load_set(options.set, expected["set"], runner.chart_start_line("<bundle>")), digest, Path(__file__).resolve())
        runner.require_approved(found, expected)
    except (runner.RunRefused, vectors.SetRefused) as exc:
        raise Stop(10, str(exc)) from exc
    machine = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine(), platform.machine())
    if system != f"{platform.system().lower()}/{machine}":
        raise Stop(10, f"the engine file is for {system}")
    return found


def isolated(runner):
    try:
        runner.require_isolated()
    except runner.RunRefused as exc:
        raise Stop(11, str(exc)) from exc


def stand_in_tests(options, shown):
    with open(shown, "wb") as out:
        try:
            code = subprocess.run(
                [sys.executable, "-B", str(options.tree / "tests/engine/check_runner.py")], stdin=subprocess.DEVNULL,
                stdout=out, stderr=subprocess.STDOUT, timeout=300,
                env={"PATH": "/usr/bin:/bin", "HOME": os.environ["HOME"], "PYTHONDONTWRITEBYTECODE": "1",
                     "PYTHONPATH": f"{options.tree / 'src'}{os.pathsep}{options.site}"},
            ).returncode
        except subprocess.TimeoutExpired as exc:
            raise Stop(12, "the runner's own tests do not end here") from exc
    if code:
        raise Stop(12, f"the runner's own tests fail here; see {shown.name}")


def is_address(text):
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def nameservers(file=Path("/etc/resolv.conf")):
    """Those that a resolver takes: the first three lines that hold an address, or this machine if there is none."""
    try:
        lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []
    named = [line.split()[1] for line in lines if line.startswith("nameserver") and len(line.split()) > 1]
    return [name for name in named if is_address(name)][:3] or ["127.0.0.1"]


def tried(runner, kind, address, sent):
    """One try to leave. Gives back by how much it moved the count, and whether the system took it at all."""
    counter, taken = runner.LeaveCounter(), False
    try:
        with contextlib.suppress(OSError), socket.socket(socket.AF_INET6 if ":" in address[0] else socket.AF_INET, kind) as probe:
            probe.settimeout(1)
            probe.connect(address)
            taken = True
            if sent:
                probe.send(sent)
                probe.recv(512)
        time.sleep(0.2)
        return counter.count(), taken
    finally:
        counter.close()


def leaving_is_counted(runner):
    """What an engine could do that wants to leave: ask a name server, past any helper program; send a datagram; open a
    connection. Each alone has to move the count; gives back by how much. 192.0.2.1 is an address of the documentation range,
    so nobody has it. A name server that this system cannot even ask, say one with an IPv6 address where IPv6 is off, is
    passed over, as a resolver goes on to the next one; the second value is how many. The first one that can be asked decides."""
    counted, passed_over = {}, 0
    for server in nameservers():
        counted["name lookup"], taken = tried(runner, socket.SOCK_DGRAM, (server, 53), QUESTION)
        if taken or counted["name lookup"]:
            break
        passed_over += 1
    counted["datagram"], _ = tried(runner, socket.SOCK_DGRAM, ("192.0.2.1", 9), b"x")
    counted["connection"], _ = tried(runner, socket.SOCK_STREAM, ("192.0.2.1", 443), b"")
    return counted, passed_over


def machine_facts():
    memory = Path("/proc/meminfo")
    return {
        "system": platform.system(), "release": platform.release(), "machine": platform.machine(), "cpus": os.cpu_count(),
        "memoryKiB": int(memory.read_text().split()[1]) if memory.exists() else None,
    }


def play(runner, options, found):
    folder = Path(tempfile.mkdtemp(prefix="opa-run-"))
    out = io.StringIO()
    try:
        copy = folder / options.engine.name
        shutil.copyfile(options.engine, copy)
        if sha256(copy) != found["engine"]:
            raise Stop(10, "the copy of the engine file differs")
        copy.chmod(0o500)
        with contextlib.redirect_stdout(out):
            return runner.main([
                "run", str(options.set), "--seal", found["set"], "--engine", str(copy), "--out", str(options.results / "record.json"),
                "--approved", str(options.expect), "--started-by", str(Path(__file__).resolve()),
            ])
    finally:
        (options.results / "verdicts.txt").write_text(out.getvalue(), encoding="utf-8")
        shutil.rmtree(folder, ignore_errors=True)


def main(arguments=None):
    parser = argparse.ArgumentParser(allow_abbrev=False, add_help=False)  # no way to end with 0 without a run
    whole = lambda text: Path(text).resolve()  # noqa: E731
    for name in ("tree", "site", "set", "engine", "expect"):
        parser.add_argument("--" + name, type=whole, required=True)
    kind = parser.add_mutually_exclusive_group(required=True)
    kind.add_argument("--results", type=whole)
    kind.add_argument("--checks-only", type=whole)
    options = parser.parse_args(arguments)
    folder, prefix = (options.results, "") if options.checks_only is None else (options.checks_only, "checks-")
    try:
        folder.mkdir()
    except FileExistsError:
        print("STOPPED: the folder for the results stands already; what lies there is another start's", flush=True)
        return STANDS_ALREADY
    began, code, state = time.monotonic(), 3, "BROKEN"
    facts = {"steps": []}

    def step(name, action):
        value = action()
        facts["steps"].append({"step": name, "atSecond": round(time.monotonic() - began, 1)})
        print("ok:", name, flush=True)
        return value

    try:
        sys.dont_write_bytecode = True
        sys.path[:0] = [str(options.tree), str(options.tree / "src"), str(options.site)]
        from tests.engine import run_opa_engine as runner, vectors

        facts["machine"] = machine_facts()
        facts["software"] = runner.software()
        found = step("digests", lambda: compare(runner, vectors, options))
        step("only loopback", lambda: isolated(runner))
        step("stand-in tests", lambda: stand_in_tests(options, folder / f"{prefix}stand-in-tests.txt"))
        if platform.system() == "Linux":
            facts["leavingCounted"], facts["nameServersPassedOver"] = step("leaving was tried", lambda: leaving_is_counted(runner))
            missed = [name for name, count in facts["leavingCounted"].items() if not count]
            if missed:
                raise Stop(13, "tried on purpose and not counted: " + ", ".join(missed))
        if options.checks_only is not None:
            code, state = ONLY_CHECKED, "ONLY_CHECKED: nothing was missed, no engine was started, there is no result"
        else:
            code = step("run", lambda: play(runner, options, found))
            state = {0: "ALL_PASSED", 1: "NOT_ALL_PASSED", 4: "ALL_PASSED_FINER_FAILED"}.get(code, "REFUSED")
    except Stop as exc:
        code, state = exc.code, f"STOPPED: {exc}"
    except BaseException as exc:  # not only Exception: RunRefused is none, and Python's own end code for an error is 1
        place = traceback.extract_tb(exc.__traceback__)[-1]  # type and place only: a text could hold a value of the set
        code = 2 if type(exc).__name__ == "RunRefused" else 3
        state = f"{'REFUSED' if code == 2 else 'BROKEN'}: {type(exc).__name__} at {Path(place.filename).name}:{place.lineno}"
    finally:
        facts.update(state=state, endCode=code, seconds=round(time.monotonic() - began, 1))
        (folder / f"{prefix}machine.json").write_text(json.dumps(facts, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        if options.checks_only is None:
            names = sorted(path.name for path in folder.iterdir() if path.is_file())
            (folder / "RESULTS.sha256").write_text("".join(f"{sha256(folder / name)}  {name}\n" for name in names), encoding="ascii")
    print(state, flush=True)
    return code


if __name__ == "__main__":
    try:
        end = main()
    except Exception as exc:  # the folder or a file in it could not be written
        print(f"BROKEN: {type(exc).__name__}, and machine.json may be missing", flush=True)
        end = 3
    raise SystemExit(end)
