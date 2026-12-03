# Development Workflow & Phase Gates

Repository: https://github.com/jamesyuvaraj27/Forensic (**public**: never commit evidence, dumps, keys, PDFs of papers, or personal data)
Target venue: **IEEE ISDFS** (International Symposium on Digital Forensics and Security)
Related: [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) · [PROGRESS.md](PROGRESS.md) · [PRECAUTIONS.md](PRECAUTIONS.md)

## Core rules
1. GitHub is the single source of truth for code and docs.
2. Work one phase (or plan step) at a time: **research → plan → implement → test → validate → document → commit → push**.
3. **Commit and push only after the phase passes its tests and "Done when" criteria.** One clear, documented commit (or tag) per completed phase.
4. On errors in a later phase: find the root cause, fix it systematically, or **revert to the last stable phase tag** and try an alternative method.
5. An alternative implementation is re-tested in full before it is committed.
6. Every external repo, library, tool or dataset is **evaluated before download or integration** (checklist below).
7. Every major decision cites a paper, documentation or experimental evidence, and is logged in `docs/DECISIONS.md`.
8. Contributions beyond the base paper (Kim et al., 2025) are tracked explicitly in `docs/CONTRIBUTIONS.md`.
9. Documentation is continuous: architecture, decisions, tools, datasets, configurations, tests, problems/solutions, results. It becomes the paper.
10. Never move to the next phase until the current one is implemented, tested, reviewed, committed and pushed.

## Phase gate checklist (copy into PROGRESS.md for each phase)
```
Phase/step:
[ ] Relevant PRECAUTIONS.md sections reviewed
[ ] Research & resources evaluated (docs/RESOURCES.md updated)
[ ] Implementation complete
[ ] Unit tests pass (pytest)            → output saved/linked
[ ] Validation against known answers / ground truth
[ ] Docs updated (DECISIONS, PROGRESS, storage maps, etc.)
[ ] No secrets / evidence / personal data staged (git status + diff reviewed)
[ ] Commit message: "phase-X.Y: <summary>" + test summary
[ ] Tag stable point: phase-X-stable (end of each phase)
[ ] Pushed to origin/main
```

## External resource evaluation checklist (docs/RESOURCES.md)
For each repo, library, tool or dataset, **before** downloading or installing:
| Criterion | Check |
|---|---|
| Relevance | Solves a concrete step in the plan? |
| Reliability | Maintainer reputation, stars/forks, recent commits, open issues |
| Compatibility | Python version, OS (Windows), browser/app versions supported |
| Documentation | README, examples, API docs |
| Dependencies | Count, native libraries, known vulnerabilities (`pip-audit`) |
| Licence | Compatible with our MIT/Apache release? (watch for AGPL/GPL) |
| Security | Official source only; verify hashes/signatures; read install scripts; run untrusted code only in the VM |
| Suitability | Used in peer-reviewed forensic work? Can results be validated? |
| Decision | Adopt / Cross-validate only / Reject + reason |

## Dataset evaluation checklist
Authenticity · relevance · availability · licence/terms · integrity (hashes) · ethical status (no real personal data) · suitability for the experiment matrix.

## Recovery procedure
```
git log --oneline --decorate        # find the last phase-X-stable tag
git switch -c retry/phase-Y phase-X-stable   # branch from the stable point
# implement the alternative, test fully, then merge to main and push
```
Do not force-push `main`. Do not delete stable tags.
