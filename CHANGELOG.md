# Changelog

This replaces the `RELEASE_NOTES_<version>.md` files this repository used to keep, one per release. Each
version is the lead sentence of that file plus one line per section; where a version had no file at all,
the entry comes from its commit and says so.

The files are gone, so this is the only copy of each version's account in the repository. That is the
reason it is written out rather than pointed at: a note opened once and never again is 43 files in the
root for the sake of a reader who is already here.

## v1.21.1 — 2026-11-27

### Security

- **A destination reached through a link is refused, not only one whose written name is refused.**
  Checking the path a caller typed answered a narrower question than the one that matters: the same
  directory can be reached by a second name, and only the resolved one says where a write would land.

### Added

- **`FORMAT_MATRIX.md`, with a test that keeps the document honest.** What each format layer can and
  cannot tell this tool apart was spread across commit messages and a TODO; it is a table now, and the
  test fails when the table and the code disagree in either direction.

### Changed

- **The per-release notes are gone.** 43 `RELEASE_NOTES_<version>.md` files in the root became this
  file, which is also where the release workflow now takes the body of each GitHub release from.
- **`--purge` is documented in the README**, next to the staging it ends.
- **Python 3.9 is gone from the ubuntu matrix cell**, which the runner no longer offers.
- **The security direction is paused where a reader meets the rules first**, with the direction it
  points at recorded rather than left as an abandoned thread.

## v1.21.0 — 2026-11-01

The fifth beat, on the copy and never on the original.

- **`--purge`.** The six beats this family aims at are: see, interrogate, force into view, deactivate, execute, purify.
- **What this is not.** It is not a cleanup of an infected machine, and it is not a repair of an infected binary.
- **467 tests** (was 462). The five new ones are about refusal except the first: the hash that does not match, the path that is not a shuttle, the confirmation that is missing, and the original that mus…

## v1.20.5 — 2026-10-21

A packaging patch. Nothing in the tool behaves differently.

- **The sdist shipped a test suite that could not run.** The 1.20.4 sdist carried `test/test_*.py` and nothing else from that directory.
- **What changed.** `MANIFEST.in` now names what the tests need: the whole `test/` directory, `tools/`, `PERSONA.md`.
- **Verified on the artifact, not on the checkout.** The check is the one that found the defect: unpack the built sdist somewhere that is **not** the repository and run the suite there.

## v1.20.4 — 2026-10-21

**What PyPI serves as 1.20.3 is not this tree.** Two commits landed after that tag and kept the version number: the measured YARA draft, and the window.

- **The window.** `--window` draws the human report in a window this tool paints itself — 716x385 at 2x — from `panel.json` and `font.json` exported by Ichiwatashi and embedded here, each with a checksum compared before anything is drawn.
- Three things that only building it found
- **`--neutralize`: producing the variant this tool could already recognise.** Two bytes at offset zero become `XX`. The loader refuses the file and every byte the analysis reads stays where it was.
- **The cross-tool contract agrees on facts, not on bytes.** The old contract asked this tool's variant and its sibling's to share a sha256.
- **Every ceiling is answerable.** Nine caps used to live where their parsers sat.
- **The prose is checked against the code, in both directions.** `PERSONA.md` ships with neither the wheel nor the sdist, so a line changed there and nowhere else changes nothing for anybody who installed the tool — and nothing noticed.
- **The corpus keeps both layers, and says which question a number answers.** `manifest.jsonl` holds the ten diffable fields; `raw/<sha>.json` holds the scan row, which is the re-measurable one and the only place `all_imports` survives.
- **YARA: measured, and optionally parsed.** The draft rule measures each candidate string's selectivity over a benign corpus and records the observed hit count in the rule's `meta`.
- **The release pipeline was checking less than it looked.** The wheel check named two files, and this release adds three.
- **491 tests** (was 389 at 1.20.3), green on Python 3.9, 3.12, 3.13 and 3.14, with 20 skipped where a fixture cannot be built on the host.

## v1.20.3 — 2026-10-06

The gate now judges capability before harm, and capability has a definition of its own.

- **What "strong" means, kept apart from "harmful".** The tool goes after strong things, and the previous ordering could not express that: it led with a destructive finding at high severity, so **a file carrying one destructive keyword outranked a deeply layered one that took real work to build.** Capability is n…
- **The order, and why harm is second rather than removed.** **Capability first, harmfulness second, stubbornness third.** **Harm is intent and capability is fact, and this tool deals in facts** — that is the whole reason it refuses to reach a verdict.
- **The mistake the new tests pin.** `destructive` is deliberately **not** a capability signal.
- **A regression an existing test caught.** The first version printed `wrapper: present` for a wrapper, because it handled a string and the report carries a mapping whose inner key holds the name.
- **389 tests** (was 381), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.20.2 — 2026-10-06

A corpus row now says how much of the file it measured.

- **Three things that used to look identical.** A row measured over the whole file, a row measured over a prefix because a scan was bounded, and a row from an older schema that never recorded coverage **all had the same shape.** So in a diff — and the manifest exists to be diffed — **"this field changed" an…
- **Derived from the row, not declared by the writer.** `coverage_of()` reads the answer out of the row instead of asking the writer to state it, because **a writer that has to remember will forget** and the evidence is already present: every bounded scan in this project records that it stopped.
- **And the default is the part that matters.** **A row that carries no coverage bookkeeping is `unknown`, not `complete`.** The absence of a truncation flag and the absence of any bookkeeping are different facts.
- **A note on the release itself.** The first attempt at this tag **failed the release workflow**, because the notes file was not in the tree.
- **381 tests** (was 375), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.20.1 — 2026-10-06

The performance debt from 1.18.0, measured and paid.

- **What the measurement says.** On a 4.56 GB Windows ISO:
- **Three findings, and the third is the one that changes the code.** **The cost was in the loop, not in the coverage.** Stepping through every byte position in Python took minutes; asking `bytes.find` for the signature takes 3.1 seconds over the same 4.56 GB.
- **Two real bugs found by doing this.** **The loop's advance was placed only at the end of the body**, so on the full-file path every `continue` and every hit re-found the same candidate.
- **375 tests**, green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.20.0 — 2026-10-06

The invariant everything else rests on, now defended instead of merely true.

- **It held by accident.** `"Never runs the target."` was stated in two documents and one argparse help string, and **nothing checked it.** It held because nobody had written the path — a property of the code as it happens to be, not a property anyone was defending.
- **Three attempts, and the first two are the lesson.** **The first version** inspected only literal argv and skipped computed ones.
- **What the audit found, for the record.** Six spawning calls exist, and every one of them either **asks the machine a question** (PowerShell for Defender settings, Security Center registration) or **hands a file to a scanner that reads it** (`MpCmdRun.exe -Scan -File`, `clamscan`).
- **Two things the tests had to be taught, both from evidence.** **The report field is `executed_target`, not `executed`.** The first assertion used the guessed name, found nothing, and **would have passed a report that ran the file in a differently-named field.** **A bare "execut" substring was too wide.** It caught `secti…
- **375 tests** (was 368), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.19.0 — 2026-10-06

The handoff now asks about the variant. It is a one-link fix and the link was load-bearing.

- **The chain stopped one short of its own reason for existing.** Neutralising a sample produces a second artifact **whose entire purpose is to be handed to an engine** — and `--handoff` only ever looked at the original and the unpacked contents.
- **What it does now.** Targets are the file, whatever an unpack found inside it, **and any variant**: * **declared first** — a caller that ran a repair can name its outputs * **detected second** — a sibling `<stem>_defanged*` beside the target, because somebody who has just repaired…
- **And the report says what a verdict on a variant is worth.** **A verdict on a modified file says something different from a verdict on the original**, so the two are never folded together silently — and the sentence that says why travels with the claim.
- **Checklist.** `P1-1` and `N-2` move to done. The remaining parity work is `N-1`/`N-3` (Torikago's own `neutralize`) and `X-2`/`X-3`/`N-4` on both sides, since aligning two artifacts requires first saying what the artifact is.
- **368 tests** (was 364), green on Python 3.9, 3.12, 3.13 and 3.14, and run here on two interpreters with and without `pyzipper`.

## v1.18.0 — 2026-10-06

Two searches stopped at a fixed offset, and a persona that has to match the behaviour.

- **Scans that read as absence.** The boot-sector scan stopped at **8 MB** and the runtime-marker search at **6 MB**.
- **An independent persona has to match its behaviour.** Both Nanodesu and Torikago were settled as **independent personas**, which — per the rule already recorded for this work — means **the text and the behaviour must agree across layers, because behavioural deviation is the persona collapsing.** So the behaviour…
- **`CHARACTER_AMARYLLIS.md` and `PERSONA.nsfw.md`.** Her sheet, and her adult register kept separate for the reason Nanodesu established: a main file carrying "she can be lewd" hands that to people who asked for a safety tool and never asked for this.
- **Also recorded: a persona does not ship.** Measured — Nanodesu 1.7.0's sdist contains no `PERSONA.md`.
- **364 tests** (was 360), green on Python 3.9, 3.12, 3.13 and 3.14, on two interpreters here with and without `pyzipper`.

## v1.17.0 — 2026-10-06

The three remaining P0s from the code review.

- **The directory count was ignored, so section headers became directories.** `parse_pe` iterated its own list of fifteen directory names unconditionally, so a PE declaring `NumberOfRvaAndSizes = 2` had **everything after the optional header parsed as directories — which is the section table.** The invented entries were built from secti…
- **Virtual size and file-backed size were treated as one.** `vsize > rawsize` is **normal**: the tail is zero-filled at load time and simply absent from the file.
- **The staged copy was never hashed after being copied.** The shuttle entry's name carries the hash of the file that was *analysed*; the bytes were read at a different moment.
- **360 tests** (was 348), green on Python 3.9, 3.12, 3.13 and 3.14, on two interpreters here with and without `pyzipper`.

## v1.16.0 — 2026-10-06

Three P0s from a code-level review, all confirmed against the source — plus one defect the fixes themselves introduced, which is the part worth reading.

- **The vault unsealed with `extractall()`.** `sample_vault.extract()` checked that the container was encrypted and then did exactly what the member names said.
- **The download verified the wrong object.** The comment said *"verify it against the hash we asked for"* and the code verified the **archive**.
- **And the fetch path treated a three-state result as a boolean.** `is_encrypted_zip` returns `None` when it cannot check, and `not None` is `True`.
- **Which exposed a design conflict worth naming.** The old code warned that an archive was unencrypted and **left the plaintext sample in place**.
- **CI.** **It had never passed on this branch.** Failing since 1.13.0 — the fixture paths hard-coded a drive that does not exist on a runner — and the failures were misread as queueing more than once.
- **348 tests** (was 325), green on Python 3.9, 3.12, 3.13 and 3.14, and run here on two interpreters with and without `pyzipper` because the interesting behaviour differs between them.

## v1.14.2 — 2026-10-06

No release notes were kept for this version; the entry comes from its commit.

- **The edition is read from `EditionId`, not `ProductName`.** `ProductName` carries the marketing name,
  which differs between editions that behave the same way here. The DISM answer is recorded beside it,
  so a disagreement between the two is visible instead of being resolved silently.

## v1.14.1 — 2026-10-06

The isolation document now says what is true **on this machine**, not only what is generically true.

- **What the generic table missed.** The first version recommended Windows Sandbox and named WSL as the tempting mistake.
- **So the document now answers the question it was asked.** **Conclusion for this machine: there is no available disposable isolation for Windows PE samples.** It adds what to do instead — **do not unseal**; a sealed artifact is inert and still useful, since `--handoff` can be pointed at the zip and the corpus can reco…
- **314 tests**, unchanged — this release is documentation, and the facts in it were measured rather than recalled.

## v1.14.0 — 2026-10-06

`WORKFLOW_ISOLATED.md`: the procedure for handling what `take-samples` fetches.

- **Why a workflow document is part of the product.** **A sealed artifact is inert** — an AES-encrypted zip, nothing double-clicks into execution — so the residual risk is not *"the sample will run"*.
- **Two tempting mistakes it names rather than assumes away.** **A sandbox with network lets the sample phone home.** That is not hypothetical for these collections: a RAT's entire function is reaching a command server, and an isolated-but-online run reports your IP to whoever is listening.
- **The shape of the workflow.** acquire on the host -> lands SEALED. Not executable, not readable by a scanner.
- **What the document says it does not do.** * Does not make the sample safe to **run** — it makes it safe to *look at* * Does not protect against a mistake made **on the host**, outside the sandbox * Does not survive a read-write mount or a clipboard, both of which are switched off for that reason * **D…
- **314 tests**, unchanged — this release is documentation.

## v1.13.0 — 2026-10-06

`take_samples.py`: filling a corpus in one command, with the refusals already applied.

- **Why a batch tool.** **Taking twenty samples one hash at a time is twenty deliberate acts**, and the friction pushes toward taking fewer, or taking carelessly.
- **What it decides, and what it does not.** **It does not decide whether to take samples.** That is the machine owner's call, and running this is that call being made.
- **The filters exist for a specific failure.** **Only PE types by default** (`exe`, `dll`, `sys`, `scr`, `cpl`; `--types any` overrides).
- **The refusals are the single-sample ones, reused.** The destination rules are called from `sample_fetch`, not reimplemented, so the batch cannot drift away from the single path — and **both** the vault and the work directory are checked, because the loose download is also somewhere a sample sits.
- **On the decision itself.** The tool carries the decision out; it does not make it.
- **314 tests** (was 301), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.12.0 — 2026-10-06

The download path was exercised for the first time, and `--handoff` turned out to be invisible.

- **What found this.** `--fetch-bytes` had **never actually been run.** Every fetch through this provider had been metadata only, so the code that downloads, verifies and seals had never been executed — and the first person to press it would have been the user, on a real sample.
- **`--handoff` produced no output.** The verdicts went **only** into `report.json`, and that file is written **only** when `--out` is given.
- **What the output says.** The Security Center note is the point of `--posture` appearing where it is load-bearing: on this machine a third-party product holds the registration, so **a clean Defender verdict is weaker than it sounds**, and saying so at the moment of the verdict is when…
- **And a mistake of my own worth recording.** While moving that print, I cut a twenty-line block out of `main` with string slicing and **corrupted the file** — the `--out` writer and part of the `--feed` block went with it.
- **301 tests** (was 296), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.11.0 — 2026-10-06

Two providers wired end to end, and a design rationale corrected by measuring it.

- **The key follows the provider.** `--source malshare` was sending the **abuse.ch** key to MalShare and getting a bare `HTTP 400`.
- **`--quota` parsed the wrong shape.** MalShare returns JSON (`{"LIMIT":2000,"REMAINING":2000}`).
- **The design rationale was wrong, and one measurement showed it.** The assumption written into the module was that a second provider fills the first one's blind spot.
- **`--recent`, and it says what it is not.** Lists the last 24 hours, and **prints that this feed is a bulk source rather than a targeted one** — so nobody reads a thin day as an empty collection.
- **296 tests** (was 290), green on Python 3.9, 3.12, 3.13 and 3.14, on two interpreters here.

## v1.10.0 — 2026-10-06

A second sample provider, and browsing separated from taking.

- **`--tag`: see what a collection holds before committing to anything.** A table of what MalwareBazaar holds under a tag: hash, type, size, first-seen, name, plus a type breakdown.
- **A second provider, for the reason a blind spot is invisible.** `--source malshare` (needs `MALSHARE_TOKEN`; register at malshare.com).
- **One difference between the two providers that matters to whoever handles the file.** **MalwareBazaar serves a password-protected zip.
- **The rules did not move.** Destination checks, local hash validation, metadata-first, protection-state recording — all of them run **before** any provider is consulted, and a test asserts the ordering.
- **290 tests** (was 281), green on Python 3.9, 3.12, 3.13 and 3.14, run on two interpreters here with and without `pyzipper`.

## v1.9.0 — 2026-10-06

The sample channels move in: a fetcher and a vault, both of which existed only in a scratch directory that gets cleaned.

- **Why they needed a home.** The fetch tool and the vault had been written and used, and lived **only** at `E:\Quarantine\` — a directory that exists to be deleted.
- **`pip install torikago[vault]`.** The vault needs real AES and **there is no fallback.** The Python standard library cannot write encrypted zip members — it will cheerfully set the encrypted bit and write plaintext, which is why every archive is **verified by failing to read it back without th…
- **Four defects found while moving them.** **The vault reported a sealed archive as unencrypted.** `--vault-list` on an interpreter without `pyzipper` said `encrypted=False` for a genuinely AES-encrypted file — a confident statement produced by an inability to read it.
- **Destinations are refused, not sanitised.** Never inside the workspace, the cache area, a git repository, or on `C:`.
- **280 tests** (was 256), green on Python 3.9, 3.12, 3.13 and 3.14, and run on **two interpreters here** — with and without `pyzipper` — because the interesting behaviour differs between them.

## v1.8.0 — 2026-10-06

The corpus is now an instrument rather than a pile.

- **The gap.** `corpus/manifest.jsonl` holds **1,161 measurements of real installed software** — and until this release **nothing read it**.
- **What it does.** Re-measures a tree and reports how verdicts differ from the manifest, grouped by field, with the before and after for each.
- **And what it refuses to do.** **It reports differences; it does not judge them.** A change caused by a detector edit is *expected*; a change nobody expected is a bug.
- **It also cannot measure false negatives.** The corpus is legitimate software, so it can show a detector still does not cry wolf.
- **Two mistakes of mine, both kept in the code.** **The verifier measured its own manifest.** `--corpus-write` had already learned to skip it; the verifier did not, so every run reported one phantom addition — the report's own output.
- **256 tests** (was 245), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.7.1 — 2026-10-06

Documentation for features that shipped without any.

- **The gap.** `--handoff` had been released in **three** versions and its flag name appeared **zero** times in the README.
- **What is documented now.** * **Every flag in `Usage`**, including a note saying why: three of them shipped unmentioned.
- **And a small confession in the text.** The paragraph explaining the platform bug first spelled the Windows path out, and writing it through a shell heredoc turned the two characters before `askmgr` into a real tab — **the fifth time that has happened in this project**, twice corrupting a test fixtu…
- **245 tests**, unchanged — this release is documentation, and the suite is the check that nothing else moved.

## v1.7.0 — 2026-10-06

`--posture` now audits the endpoint-protection registration itself: **contradictions between what a product declares and what can be observed**.

- **The mechanism, and why it is worth auditing.** A product registers with Windows Security Center, states that it is enabled and protecting in real time, and **Windows turns Defender off in response**.
- **What it checks, and the asymmetry it states every time.** **Finding a contradiction means something.
- **Four things this got wrong first, all kept in the code.** **The path was parsed with the host's rules, not Windows'.** CI is a Linux runner, where `pathlib.Path(r"C:\Windows\System32 askmgr.exe").name` is **the entire string** — a backslash is not a separator there.
- **Observed on this machine.** **Tencent PC Manager holds the Security Center registration alongside Defender**, and its declared executable (`…\QQPCMgr\17.11.28973.206\QQPCMgr.exe`) **does not exist**.
- **Read-only, still asserted.** No setting is written by any of this. It queries WMI, the filesystem and a service list.
- **242 tests** (was 227), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.6.1 — 2026-10-06

`--posture` gets the boundary notice it was missing, modelled on the Tor/Firefox auditor's rule.

- **What was wrong with 1.6.0.** The report was correct and read-only, but it presented its findings **without saying what it cannot address**, and a reader could take a clean result as a statement about safety.
- **The notice, and why it travels with every result.** Four lines, verbatim, attached to **every** return path — including the error paths: **Error paths included, and that is the point.** Attached in one place, the notice would be missing from exactly the results a careless reader is most likely to over-read — a…
- **What this deliberately is not.** **It is not an antivirus and not a replacement for one.** The honest reason is not modesty: real-time interception, behavioural blocking and kernel-level defence are not observable from a static read, so a tool claiming that role would promise coverage it cann…
- **Read-only, still asserted.** No `Set-MpPreference`, `Add-MpPreference`, `Remove-MpPreference`, `Set-MpComputerStatus` or `Stop-Service` appears in the source, and a test fails if one is added.
- **227 tests** (was 220), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.6.0 — 2026-10-05

`--posture`: a read-only report on what is actually protecting this machine, and where it conflicts with itself.

- **Why this and not something else.** There is a real argument that security tooling should be able to **replace what a security centre decides and does** — detection, verdict, quarantine, record.
- **What it reports, and why each item is worth a line.** * **Whether Defender's engine is watching, and whether it is the one doing the watching.** A third-party product can hold the Security Center registration while Defender's engine still answers scans — observed here: **Tencent PC Manager is registered alongside…
- **Read-only, and that is asserted.** `Set-MpPreference`, `Add-MpPreference`, `Remove-MpPreference`, `Set-MpComputerStatus`, `Stop-Service` — **none of them appear in the source**, and a test fails if one is added.
- **One thing it deliberately does not know.** **It has no idea where samples are kept.** The vault check stayed beside the vault, because a shipped package that knows the path to a malware collection is a package that leaks it.
- **220 tests** (was 207), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.5.0 — 2026-10-05

A corpus of measurements that survives, and the two flags that were needed to build it honestly.

- **Why.** An earlier sweep of this machine produced **248 measurement records**, and a few weeks later they were gone — deleted with a scratch directory.
- **The first corpus built was worthless, and the reason is instructive.** **1,496 records with exactly one PE among them.** `scan_tree` walks every file, and a drive's shallow directories are mostly archives and images — so the manifest described zip files and said nothing about the detectors.
- **What the corpus says so far.** **1,161 real PE files** from installed commercial software (Adobe, Autodesk, FabFilter, Live2D, game engines): **198 files carry attention**, and 153 of those are the packer verdict landing on legitimate signed software.
- **Two properties of the corpus itself.** **A malformed manifest is an error, not a shorter list.** A corpus that quietly loses rows is worse than one that refuses to load.
- **207 tests** (was 189), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.4.0 — 2026-10-05

Hand the evidence to the engine that is actually running, and never claim its verdict as your own.

- **`--handoff`.** Torikago reaches no conclusion about whether a file is malicious — that is the whole reason it is useful — but "we do not judge; we hand it to something that does" is only real if the something is reachable.
- **Two defects found while building it.** **A missing engine returned `ok: True`.** Pointing `--handoff` at an MpCmdRun that does not exist produced a successful-looking result with an empty verdict list — **which a reader would take as "it found nothing."** That is the single most dangerous way this…
- **The boundary, written into SECURITY.md.** This release also adds the claims the tool will not make, because a capability like `--handoff` is exactly where discipline erodes: * **It will never say a file is safe** — including on the strength of a clean verdict from an engine it handed the file to.
- **189 tests** (was 176), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.3.4 — 2026-10-05

`--unpack` now follows a wrapper inside a wrapper.

- **The limit removed the entry it was meant to find.** `find_inner_executables` ordered by path and took the first 40.
- **And wrapper detection used a head peek, when the cookie is at the end.** Same shape of mistake as an earlier one in this project, one function over.
- **The bounds, and why each exists.** Recursion without bounds is a tool that can be told to write an unbounded tree of files: A broken nested archive is recorded as a skipped entry and the walk continues: one failure must not cost the analysis of the others.
- **176 tests** (was 165), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.3.3 — 2026-10-05

The STIX output could not be imported by anything.

- **What was wrong.** A generated bundle was handed to the official `stix2` library for the first time: **The whole bundle was rejected.** STIX 2.1 permits custom properties, but requires them to be declared by an `ExtensionDefinition` object in the same bundle;
- **The fix.** The property was written and **never read anywhere in the project**, so it did not warrant an `ExtensionDefinition`.
- **And the check is now part of the suite.** `test/test_feed_validation.py` validates output against the official library when it is installed, and **skips when it is not**.
- **A test that asks the other question.** The new tests ask *would a consumer accept this*, which is a different question from *is this the shape I meant*.
- **165 tests** (was 153), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.3.2 — 2026-10-05

Publishing moves to CI, and the project pages stop being dead ends.

- **Releases are now made by pushing a tag.** `.github/workflows/release.yml` fires on a `v*` tag and does the two useful things: puts the package on PyPI, and attaches these notes to the GitHub release.
- **The project pages have links now.** `[project.urls]` was never declared, so both PyPI pages were dead ends — no repository, no issue tracker, no changelog.
- **Version, in one place.** `VERSION` now comes from the package metadata when the package is installed, falling back to a `_SOURCE_VERSION` constant only when the module is loaded **by path** — which the sibling tool does when it finds `nanodesu.py` on disk.
- 153 tests, green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.3.0 — 2026-10-05

Rank what is unusual; keep what is merely true.

- **The attention list was mostly noise.** A sweep of **298 real binaries** from an ordinary drive, measured rather than guessed: And `attention` was `len(reasons)`.
- **This corrected a claim made an hour earlier.** From a 101-file sample, 1.2.0's notes reported that 40 with a full build path meant the debug signal was *"selective rather than noise"*.
- **The fix.** `assess` now separates the two: * **`reasons`** — what is unusual.
- **A second false positive, from the same sweep.** ICU's data DLLs — `icudt71.dll` at 30 MB and `icudt73.dll` at 37 MB, each one `.rdata` section and nothing else — were reported as **"likely packed, evidence: no imported functions"**.
- **What rebuilding `assess` cost me.** I read the first 46 lines of the function and rewrote the whole of it — so the part after them, **including the injection triad**, the single most meaningful import signal the tool has, disappeared.
- **152 tests** (was 149), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.2.1 — 2026-10-05

A critical false positive removed, found by sweeping 108 real binaries.

- **What the sweep was for.** Every calibration before this one used two samples and a system directory.
- **The false positive.** An ordinary 51 MB remote-desktop DLL (`ToDesk\zrtc.dll`) was reported as carrying **two embedded boot sectors, severity critical.** The bytes said otherwise: It was not a boot sector.
- **Why the old rule missed it.** It looked for **any** slot that validated and stopped there.
- **Measured on both sides before adopting it.** **A tightening that also silenced the true positives would have passed a false-positive test perfectly.** So the regression test asserts both directions: a lookalike window shaped like the real one must not fire, and one-partition and two-partition boot sector…
- **Everything else held up.** Of **101** binaries scanned: That last number is the point of the feature: 40 of 101 have a real layout disclosure, so the signal is selective rather than noise.
- **149 tests** (was 145), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.2.0 — 2026-10-05

Debug information now comes from the files **inside** an unpacked wrapper, and building that exposed a real defect in 1.1.0.

- **The defect: a silent false negative.** **The debug directory sits at 95% of the file.** Measured on both real samples — **95.5%** and **95.0%** — because the sections carrying it are linked late.
- **The fix.** The reader no longer takes a buffer. `analyse_debug_info` and `parse_debug_directory` now work from a **path and a reader callable**: they read the headers to learn the layout, seek to the directory, and read only what they must.
- **Verified.** All six binaries in a real Electron directory report their CodeView record, including the 104 MB one: They name the PDB as a **bare filename**, which is Chromium's habit and not a layout disclosure — and the report says so rather than crying wolf.
- **145 tests** (was 141), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.1.0 — 2026-10-05

Reads the PE debug directory, and a `.pdb` when one shipped.

- **The CodeView record needs no second file.** The PE debug directory holds the `.pdb`'s **absolute path on the build machine**.
- **A shipped .pdb is a disclosure.** Type names, method names, source paths. On the same sample: **20 namespaces, 118 type names, 77 source paths**, recoverable in seconds where disassembling to the same understanding would have taken far longer.
- **A false denial, found and fixed while building it.** The first version read the PDB information stream **by index**.
- **Two levels of disclosure.** Chromium's official builds record just `electron.exe.pdb` — nothing beyond the fact of a debug build.
- **Also corrected.** The assessment still called a **.NET assembly** "high-entropy".
- **141 tests** (was 124), green on Python 3.9, 3.12, 3.13 and 3.14.

## v1.0.0 — 2026-10-05

The project has a name. The package is `torikago`, the command is `torikago`, the module is `torikago.py`.

- **Why the rename.** Not because the old name was ugly — because it was **wrong twice over**.
- **The category word does not disappear.** `triage` stays in the description, the keywords, and the prose — because a codename does not do ambient discovery, and somebody searching for a malware triage tool should still land here.
- **Traces, handled two different ways on purpose.** **The current tree is renamed completely** — module, package metadata, console entry point, test file, CI workflow, every user-facing string.
- **Version 1.0.0.** A rename that settles the name is the moment the interface settles too.

## v0.9.0 — 2026-10-05

The PyInstaller half is now declared as an extra, and the tool stopped shipping a directory layout.

- **An external review, and the one recommendation worth declining.** A review concluded that `triage` and `Nanodesu!` are correctly two projects with an adapter between them, and should stay separate.
- **Discovery was carrying a directory layout, in a public repository.** The candidate list held two absolute paths on the author's own disk — one of which named a personal workspace directory.
- **"Not found" now names the fix.** Two different absences have two different remedies, and they no longer share a message: *"Not found"* with no next step is what makes a tool feel broken when it is merely incomplete.
- 124 tests (was 109), green on Python 3.9, 3.12, 3.13 and 3.14.

## v0.8.0 — 2026-10-05

No release notes were kept for this version; the entry comes from its commit.

- **A managed assembly is no longer called packed**, and version numbers are no longer parsed as IP
  addresses. Both were categories borrowed from PE tooling that do not apply to a .NET image.

## v0.7.0 — 2026-10-03

Automate everything up to the step that must stay manual — and calibrate a gate on a corpus rather than on an example.

- **Staging a flagged file for a VM.** A flagged file is **copied** into the shuttle with its verdict and the evidence behind it, and the output states the part that stays manual: **The original is never moved and nothing is ever executed.** A tool that silently relocates a file out of a directory…
- **The gate is calibrated, not guessed.** Measuring first showed that one of the signals is nearly universal: **258 of 260 real system and application binaries report at least one "suspicious string"**.
- **A real false positive found on the way.** Import names were being carved out of machine code and matched as keywords, so a program whose only notable import was `CreateFileW` reported a suspicious string containing the word `file`.
- 109 tests (was 90), green on Python 3.9, 3.12, 3.13 and 3.14, on Linux and Windows.

## v0.6.1 — 2026-10-03

A real Memz build was analysed statically, and it disproved the rule written for exactly that kind of file.

- **What went wrong.** 0.5.0 added destructive-capability detection keyed on `DeviceIoControl` + `WriteFile` — the APIs an MBR overwriter needs.
- **What the real sample does import.** An input hook, a screen grabber, a crypto RNG and a launcher, with **no write-to-disk import anywhere**: a program busy with the machine while showing nothing on it, whose payload is generated or fetched at runtime rather than read from disk.
- **Calibrated on the real thing.** Three tests lock it in, and the third is the point of the exercise: **a hook alone, and a crypto RNG alone, must each stay quiet.**
- **How the sample was handled.** Nothing was executed, and no complete sample was written to disk: only the two byte ranges needed were fetched over HTTP (the PE header, then the import table).
- 90 tests (was 87), green on Python 3.9, 3.12, 3.13 and 3.14, on Linux and Windows.

## v0.6.0 — 2026-10-03

The tool was audited as an **attack surface**, not only used as a tool.

- **Resource bound added.** A single analysis loads the whole file — hashes, strings and indicators all need all of it — and peak memory measures at about **twice the file size**.
- **Repository hardening.** * **CI actions pinned to commit SHAs**, not movable tags — a tag can be retagged upstream and a workflow referencing `@v4` would run whatever it then pointed at.
- **Unchanged, and re-verified.** The safety property: **the target is never executed**, on any path.
- 87 tests (was 82), green on Python 3.9, 3.12, 3.13 and 3.14, on Linux and Windows.

## v0.5.0 — 2026-10-03

A whole class of threat was missing from the report: **files that destroy rather than infect**.

- **The gap.** An MBR overwriter needs a raw write to a physical drive and usually carries its own boot sector.
- **The new tier.** Judged on structural evidence, not on imports: The boot sector check verifies the actual format: four 16-byte entries, status `0x00`/`0x80`, a partition type the format defines, geometry in range, and bounded LBA and sector count.
- **Calibrated in both directions, because one direction proves nothing.** Three corrections, all from measuring: **False positives.** The first version keyed on `DeviceIoControl` + `WriteFile` and flagged **five benign binaries out of seven** — including this tool's own executable and `kernel32.dll`.
- 82 tests (was 69), green on Python 3.9, 3.12, 3.13 and 3.14, on Linux and Windows.

## v0.4.0 — 2026-10-03

Language identification, prompted by reviewing curated open-source security tool lists.

- **Why.** Several of those lists were checked (secrss, eet-china, Tencent Cloud, Pa55w0rd/Enterprise_-Security_tools and others).
- **What was added.** * **Rust** — rustc markers, `core::panicking`, `RUST_BACKTRACE`, `/rustc/` paths * **Go** — build ID, `runtime.gopanic`, `GOROOT` * **C#/.NET** — decided structurally * **AutoIt, Delphi/Pascal, Nim, Electron/Node, frozen Python** * A Rust or Go binary whose sy…
- **Two corrections the .NET path needed.** Both were caught by testing against real binaries rather than by reasoning: 1.
- 69 tests (was 61), no samples required. Green on Python 3.9, 3.12, 3.13 and 3.14, on Linux and Windows.

## v0.3.1 — 2026-10-03

One fix, and it is the kind worth a release on its own.

- **The injection triad was silent in the most common case.** The `VirtualAlloc` + `WriteProcessMemory` + `CreateRemoteThread` check existed only in batch scan mode.
- 61 tests, green on Python 3.9, 3.12, 3.13 and 3.14, on Linux and Windows.

## v0.3.0 — 2026-10-03

The tool unpacked and reported but left the calling to the reader.

- **ClamAV.** Runs `clamscan` over the sample and everything the unpack produced, and reports signature verdicts.
- **MISP and STIX.** Two deliberate choices: * **XML for MISP**, not JSON.
- **Also fixed.** An unrequested `--unpack` was reported as a failure.
- 59 tests (was 41), no samples required. Green on Python 3.9, 3.12, 3.13 and 3.14, on Linux and Windows.

## v0.2.0 — 2026-10-03

Three changes, in the order they matter: it now actually unpacks, it can scan a whole directory, and its signals are graded — which is what makes it usable rather than noisy.

- **Unpack for real.** The tool used to print the command to unpack a PyInstaller archive and stop there.
- **Batch scan.** `--scan DIR` answers the question a directory of unknown files actually poses: *which of these deserves my time?* Files are ranked by attention, and a clean directory says `nothing flagged` instead of printing two hundred rows.
- **Signals are graded, and the grading is the point.** A first run against a real 200-file Python distribution reported 19 interesting files.
- **Calibrated in both directions, and tested that way.** A tool that cries wolf on every system DLL is not used twice, so the quiet direction is tested as carefully as the loud one.
- 41 tests (was 21), no samples required — every fixture is synthetic, including a hand-assembled PE.

## v0.1.0 — 2026-10-03

First release. Static triage for a file of unknown provenance: it identifies, unpacks and reports, so that an engine with maintained signatures can make the call.

- **The one rule.** **The target is never executed.** Not on any code path; there is no `CreateProcess` call in this tool and no flag that adds one.
- **What it reports.** * **Identification by magic bytes**, because extensions lie: a `.png` that is really a PE is reported as such.
- **What it refuses to do.** * **Unpack runtime packers.** Themida, VMProtect and custom stubs only reveal themselves by running.
- **Verified on.** * A PyInstaller onefile build (Windows x64) — identified, wrapper read correctly, unpack routed to `nanodesu.py`.
- **Install.** No third-party dependencies, Python 3.9+.
- 21 tests, no samples required — every fixture is a small synthetic file, including a hand-assembled PE.
