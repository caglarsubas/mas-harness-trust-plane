# The sealed cases and the recorded run of the pinned policy engine

[RESULT.md](RESULT.md) says in words what the run shows and what it does not. This page says what lies here and how to
check it.

| Place | What |
|---|---|
| `set/` | the 109 cases with their expected answers, as they were played. `SHA256SUMS` names every other file; |
| | its own sha256 is the seal, `fad0288b...` |
| `run/` | what the run wrote. `RESULTS.sha256` names the files; `texts-apart.json` is not here |
| `approved/expect-run.json` | set, engine, code and commit, fixed before the start |
| `approved/ENGINE.json` | `adoption/opa/ENGINE.json` as it was at the run |
| `replay/read_record.py` | reads the record again, without an engine and without a network |
| `replay/start_run.py` | the program that started the run. It is one of the 54 files behind the common digest |
| | `10ff31c5...` of the record, and it lies nowhere else in this repository. It has no digest of its own there |

Do not change, rename or leave out a file of `set/`: the programs refuse a set that is not whole.

## The libraries

**You need** git, CPython 3.12 and one folder with the four libraries that `pyproject.toml` names: cryptography
49.0.0, cffi 2.1.0, pycparser 3.0 and planeon-harness-sdk 0.1.0. The first three are on PyPI. The last one is not: it
is built from the folder `python/` of the repository mas-harness-sdks, which has the same owner as this one. With a
clone of it beside you:

```sh
git -C mas-harness-sdks checkout a181302f81bf6a83760cfae3890551ace89f51e4
python3.12 -m pip wheel --no-deps --wheel-dir wheels ./mas-harness-sdks/python
python3.12 -m pip install --no-deps --target /path/to/the/libraries cryptography==49.0.0 cffi==2.1.0 pycparser==3.0 \
  wheels/planeon_harness_sdk-0.1.0-py3-none-any.whl
```

The second line builds the wheel; `uv.lock` has the sha256 that it should have, `9b85d01b...`. The third line puts all
four into one folder. Below, the folder is called `SITE`.

We tried these lines once from the network, on 29 December 2026, on a Mac with an Apple chip. The wheel had that
sha256. PyPI's files for the other three had these:

| Library | sha256 of PyPI's file for that Mac |
|---|---|
| cryptography 49.0.0 | `966fe0e9c67490071f14c0d2b1cb2dfb3023c5ce39457343931415f08382f2db` |
| cffi 2.1.0 | `78474632761faa0fb96f30b1c928c84ebcf68713cbb80d15bab09dfe61640fde` |
| pycparser 3.0 | `b727414169a36b7d524c1c3e31839a521725078d7b2ff038656844266160a992` |

`uv.lock` has other sha256 values for these three: it names copies that were packed again, with the same files inside.
PyPI's cffi has three empty folder entries more. On another kind of machine pip takes other files for cryptography and
cffi.

## Check it

**This one command,** in the root of a clone, copies the code as it was in the commit that brought this folder, puts
the ENGINE.json of the run back in the copy, and reads the record that lies here with it. It changes nothing in the
clone and takes a few seconds.

```bash
SITE=/path/to/the/libraries; T=$(mktemp -d) && E=fixtures/policy/engine && \
git archive "$(git log --diff-filter=A --format=%H -1 -- $E/README.md)" | tar -x -C "$T" && \
cp $E/approved/ENGINE.json "$T/adoption/opa/ENGINE.json" && \
python3.12 -I -B $E/replay/read_record.py --tree "$T" --site "$SITE" --set $E/set \
  --seal fad0288be1461f51078eb726ef0b9856d6b47ad4a9769156b5d040401a0da1de \
  --approved $E/approved/expect-run.json --started-by $E/replay/start_run.py --results $E/run \
  --out "$T/found.json" --counts "$T/counts.json"
```

**What it should print** at the end: `"differs": 0, "look": 4`, and its end code is 0.
- **DIFFERS** means that something here does not fit together. There is one harmless reason: if another commit, which
  came to main before this folder did, changed one of the 54 files of the code, or added one in their folders, the
  command says DIFFERS on main. The folders are `adoption/opa`, `deploy/helm/policy-decision`, `src` and
  `tests/engine`. The commits of the pull request always have the old state.
- **NOT READ TO ITS END** (end code 2) means that the program could not go on. Look at `SITE` first: with
  `ModuleNotFoundError` that folder is wrong or lacks a library. Otherwise the set is not whole or a file cannot be
  read.
- **LOOK** is no fault. These four lines say what the program cannot settle or what a reader should see:

| Line | Why |
|---|---|
| `texts-apart.json` did not come home | it is not here, see RESULT.md |
| whether the commit has the tree, | git can tell, where the pull request's commits are: |
| | `git rev-parse 33d708f5c9b9^{tree}` gives `e71b81ea32b8...` |
| and this tree is it | it is not, and need not be: the copy has the files of this folder and its test too. What |
| | decides are the 54 files of the code, and the line "this tree and START_RUN are the code" is on them |
| OUT-06 step 3: allowed without a question to the engine | that is what this case tests: an answer from memory |
| 1 of the author's probes went otherwise | see RESULT.md |

**What it cannot see:** a record whose maker changed every place alike would look whole. The first lines of
`read_record.py` say what else it takes as it is.

`tests/foundation/test_engine_record.py` checks the digests of the set and of the run's files in the usual tests.

## Names in the set

The set's own texts name papers that are not published. Each case quotes the sentences that it rests on, under
`proves`. Names that begin with `Build-`, and "the hub", are names of work sessions, not of people.
