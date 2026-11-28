# AI use statement

**Module:** COM7033 Secure Software Development, Assessment 1 (Software Artefact)
**Student:** Waqar Ahsan  **Student ID:** 2413684
**Date:** 28 November 2026

## Statement

I used generative AI to support the development of this project. The dates below follow the project's GitHub commit history.

### First version (committed on 11 November 2026)

I drafted the first version of the project myself and developed its architecture. I researched the design patterns, architecture, colour scheme, design and UI/UX on my own. I used generative AI (Claude Code) to:

- write the application code from my design, as AI-assisted development (the Flask application, security controls, templates and seed script);
- write the first automated tests;
- help prepare the first draft of the security report and the supporting guides.

### Interface redesign (committed on 11 and 27 November 2026)

The redesign of the interface and user experience was my own idea. I used Cursor to help rewrite the existing design (HTML templates and CSS) into the current interface, including the redesigned login page, dashboards, case page and layout.

### Further development (committed on 27 November 2026)

I used Claude Code to:

- compare the project with the assessment brief and scenario and list what was still missing;
- write code for: encryption at rest of case text, messages, staff notes and evidence files (`support/crypto.py`); a separate, append-only audit database; the secure delete operations; the trusted proxy setting and `seed.py --admin-only`; and a fix for an audit hash-chain fault that appeared when two requests wrote at the same time;
- write automated tests: unit tests, end-to-end tests over a real HTTP server, and tests for encryption, the separate databases, the delete operations and the deployment settings; label all tests by level; and set up GitHub Actions to run them;
- draw the DFD (level 0 and 1) and UML (use case, class and sequence) diagrams in `docs/diagrams/`, which are labelled as created with AI assistance in the report;
- write the deployment guide (`docs/DEPLOYMENT.md`), the `Dockerfile` and updates to the README;
- edit the security report: insert my screenshots, write or rewrite the project plan, the encryption, separate database and deletion sections, the test plan, the deployment section and Appendices A and B, and correct statements that no longer matched the code;
- compare the report with the code to check that its facts are correct;
- prepare the Git commands and commit messages, which I reviewed and ran myself;
- draft an ethical reflection, which I replaced with my own text.

### Report strengthening (committed on 28 November 2026)

I used Claude Code to:

- add explanatory comments to `support/stats.py` and `support/views.py`, and find and fix a case where the administrator's case list showed case subjects;
- write the stakeholder, data storage and scalability, traceability, ethical requirements and security library sections of the report.

## What I did myself

- Drafted the first version of the project and developed its architecture.
- Researched the design patterns, architecture, colour scheme, design and UI/UX.
- Came up with the idea and design for the new interface and user experience, and used AI (Cursor) to help rewrite the existing HTML and CSS into the current design.
- Checked each change, ran the application and tried every role (student, officer, administrator).
- Ran the full test suite (137 tests pass) and checked the GitHub Actions results.
- Created the GitHub repository, made every commit, pushed each feature branch and merged each pull request myself.
- Took all screenshots used in the report.
- Wrote the ethical reflection (report section 5.6) myself.
- Decided what to keep, change or remove, for example removing a helper script from the repository and deciding how AI-generated diagrams are labelled.

## How I checked the AI output

- Ran all 137 automated tests (34 unit, 101 integration, 2 end-to-end); all pass locally and in GitHub Actions.
- Ran the application and used each role to confirm the features shown in the screenshots.
- Reviewed the report against the code and the assessment brief.

## AI-generated content in this submission

- Code and tests: the application code was produced through AI-assisted development with Claude Code, as listed above.
- Interface: the current HTML and CSS were rewritten with the help of Cursor from my own design idea.
- Diagrams: the five diagrams in `docs/diagrams/` were created with AI assistance and are labelled in their report captions.
- Report and documentation: the sections listed above were written or edited with Claude Code.

## Limitations

AI-generated code and text can contain mistakes. I reviewed and tested the work, and the remaining limitations and residual risks are stated in the report (Sections 5.3 and 5.6).

I understand that I am responsible for everything submitted under my name and that I may be asked to demonstrate and explain the code.

## References

Anthropic. (2026). *Claude Code* [AI coding assistant]. https://claude.com/claude-code

Anysphere. (2026). *Cursor* [AI code editor]. https://cursor.com

## Appendix: evidence of AI use

The brief asks for evidence of AI use, such as dated screenshots or a copy of the AI chats. The evidence is in `docs/ai_evidence/`:

| File | What it shows | Related commit |
|------|---------------|----------------|
| `claude_code_session_2026-11-27.png` | The Claude Code session of Friday 27 November 2026, from its start at 11:24 | The commits dated 27 November 2026 |
| `cursor_ui_colour_refresh.png` | Cursor's agent applying my chalk white, ink black and acid green colour scheme to `style.css`, `logo.svg` and `favicon.svg` | `3d5a103`, 11 November 2026: "Refresh UI to chalk, ink and acid green with a distinct login" |
