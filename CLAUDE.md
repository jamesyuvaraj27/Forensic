# Project: Digital Forensic Framework for Web-Based Messaging Applications

Base paper: `Base journal (1).pdf` (Kim et al., 2025, FSI: Digital Investigation 52, 301861).
Client abstract: `abstract (1) (1).pdf`. Goal: working framework + IEEE conference paper.

## Mandatory: precautions
Before starting any implementation phase, writing experiment/test code, or running any experiment,
**remind the user of the relevant sections of [PRECAUTIONS.md](PRECAUTIONS.md)** and check them against the task.
- Implementation work → sections 0, 3, 4, 5, 7
- Testing / experiments → sections 0, 1, 2, 3, 6
- Paper writing → sections 1, 7

## Mandatory: workflow
Follow [WORKFLOW.md](WORKFLOW.md): one phase at a time; commit + push to https://github.com/jamesyuvaraj27/Forensic
**only after the phase's tests pass**; tag `phase-X-stable`; on failure, fix or revert to the last stable tag.
Evaluate every external repo/library/tool/dataset (checklist in WORKFLOW.md) before downloading or integrating it.
Repo is **public**: never stage evidence, dumps, PDFs, keys or personal data. Update PROGRESS.md after every step.

Scope rule: offline analysis of our own lab artifacts only; no components that connect to messaging platforms' live servers.
