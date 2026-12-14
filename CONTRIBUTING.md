# Contributing to Anchor

Thank you for taking the time. Anchor is open source (Apache-2.0) and maintained by a small independent team, currently
one maintainer. Replies are not instant, so please read **What to expect** below before you start.

## What helps most

- **False positives and false negatives**, with a minimal example. This is the most useful report you can send.
- **Bug reports** with the version, your platform and a way to reproduce.
- **Detectors** with tests (see the checklist below).
- **Documentation fixes**, especially where a page claims more than the code does.
- **Research critique**: a minimal counterexample, or the one assumption in our design you would challenge first.
  Negative and inconclusive results are welcome.

## What we cannot take on

- **Paid or commissioned work** through issues, pull requests or discussions. Pilots and assessments happen under a
  separate written agreement: write to tan@animuslab.dev.
- **Evaluating, running or endorsing an outside framework or test kit on a deadline.** We read what you send, and we may
  answer slowly or decline. We run outside code only in an isolated environment after checking its checksum.
- **Private source code, customer data or credentials** in any public channel. Do not post them.

## Where to put what

| You have | Use |
|---|---|
| A bug | [Issues](../../issues/new/choose), "Bug report" |
| A false positive or false negative | [Issues](../../issues/new/choose), "Detector report" |
| A research idea, critique or collaboration | [Discussions](../../discussions), category "Research collaboration" |
| A code change | A pull request (open an issue first for anything large) |
| A security vulnerability | **Not public.** Follow [SECURITY.md](SECURITY.md) |
| A commercial question | tan@animuslab.dev |

## What to expect

- We aim to **acknowledge within 7 days**. An acknowledgement is not a full review.
- A **substantive review usually takes 2 to 4 weeks**, and longer during a release.
- **Silence is not a rejection.** If you have heard nothing after 4 weeks, add a short comment and we will look.
- We may decline something out of scope. When we do, we will say why.

## Licensing and sign-off (DCO)

Anchor's open core is licensed under Apache-2.0. Under section 5 of that license, a contribution you submit is licensed
under the same terms unless you state otherwise. Commercial products built on the core (such as the Hub) are separate and
licensed separately. They may include open-core code under the Apache-2.0 terms, and your contribution stays Apache-2.0.

We use the [Developer Certificate of Origin](https://developercertificate.org/) instead of a separate agreement. By adding a
`Signed-off-by` line to each commit you certify that you wrote the change, or otherwise have the right to submit it under
the project license.

### Sign your commits (DCO)

```bash
git commit -s -m "fix: describe the change"      # adds: Signed-off-by: Your Name <you@example.org>
git rebase --signoff origin/main                 # sign off commits you already made
git push --force-with-lease
```

The name and email in the line must match the commit author. A CI check enforces this on every pull request.

## Development setup

Requirements: Python 3.10 or newer, Rust 1.85 or newer, and a C toolchain.

```bash
git clone https://github.com/AnimusLab/Anchor.git
cd Anchor
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -U pip maturin
pip install -e ".[dev,server]"
python -m pytest -q                # the full suite
anchor check .                     # Anchor's own scan must report 0 violations
cargo test --release --lib         # if you changed Rust code
```

The first build compiles the Rust kernel and takes a few minutes.

## Pull request checklist

- [ ] Tests cover the change, and the full suite passes.
- [ ] **Detector changes** include positive cases, negative cases, and a false-positive check on at least one real
      open-source repository (say which one in the pull request).
- [ ] `anchor check .` reports 0 violations.
- [ ] I did not edit `anchor/governance/*.anchor` or `GOVERNANCE.lock`. They are signed by the maintainer. Describe the
      change you need in the pull request and the maintainer will re-sign.
- [ ] `CHANGELOG.md` has an entry under `[Unreleased]`.
- [ ] Docs and messages do not claim compliance coverage. If you added or removed a detector, run
      `python scripts/rule_coverage.py --write`.
- [ ] Every commit is signed off.

Keep pull requests small and focused. One logical change per pull request is much faster to review.

## AI-assisted contributions and outreach

AI assistance is fine. **Disclose it**, and make sure you have read, understood and tested what you submit. You are
accountable for it. We may close bulk or unreviewable submissions without detailed feedback.

## Research collaboration

Open a Discussion using the "Research collaboration" form. Please include who you are and your affiliation, whether AI
assisted the message, what artifact or paper you are pointing to and under what license, and what you would like from us.

- We publish our own findings under our own name. You publish yours under your control and disclose any relationship.
- A reply from us is **not an endorsement** of you, your project or your framework. Please do not quote us or use the
  AnimusLab name or logo without written permission.

## Credit

We credit contributors in `CHANGELOG.md` unless you ask us not to.

## Conduct

Be respectful and assume good faith. Maintainers may remove comments, close threads and block accounts that are abusive or
spam. We follow the spirit of the [Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).