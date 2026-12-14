# Collaboration terms (for www.animuslab.dev/collaborate)

This document describes the terms shown on the public collaboration page.

---

## Get in Touch

If you are interested in researching, testing or integrating deterministic governance systems, we would like to hear from
you. We are a small independent team, so **please read the terms below first. Replies can take two to four weeks.**

**Open-source work, research ideas and critique:** [open a Discussion on GitHub](https://github.com/AnimusLab/Anchor/discussions/new?category=research-collaboration). This is the preferred route because the exchange stays public.

**Academic, regulatory or enterprise-pilot conversations:** [write to us](mailto:tan@animuslab.dev?subject=AnimusLab%20-%20Collaboration%20Inquiry).

**Security vulnerabilities:** never in public. See the [security policy](https://github.com/AnimusLab/Anchor/security/policy).

---

## Collaboration terms

1. **Response time.** We acknowledge messages within 7 days. A substantive reply usually takes 2 to 4 weeks, and longer
   during a release. Silence is not a rejection; if you have heard nothing after four weeks, follow up once.
2. **Unpaid by default.** We do not pay for contributions or research input, and we do not take paid commissions through
   this page. Pilots, assessments and other paid work happen only under a written agreement that both sides sign.
3. **Open-source contributions.** Contributions to the open core are licensed under Apache-2.0 and need a Developer
   Certificate of Origin sign-off (`git commit -s`). Commercial products built on the core, such as the Hub, are separate
   and licensed separately. See [CONTRIBUTING.md](https://github.com/AnimusLab/Anchor/blob/main/CONTRIBUTING.md).
4. **Independence and no endorsement.** A reply from AnimusLab is not an endorsement of you, your project or your
   framework. Please do not quote us, or use the AnimusLab name or logo, without written permission.
5. **Research exchange.** We read published and public artifacts. We run outside code only in an isolated environment,
   after checking its checksum. We publish our own findings under our own name. You publish yours under your control and
   disclose any relationship with us. Negative and inconclusive results are welcome.
6. **AI-assisted messages.** They are welcome if you say so and have read and checked what you send. You are accountable
   for it. We may close unreviewable bulk submissions.
7. **Confidentiality.** Do not send private source code, customer data or credentials. Confidentiality terms exist only
   inside a signed pilot agreement.
8. **Credit.** We credit contributors and critics by name in our changelog or papers unless you ask us not to.

---

## Where help is most useful right now

- **False-positive and false-negative reports** on real code, with a minimal example.
- **Detector precision:** better checks for a small number of high-value controls, each with tests and a real-repository
  false-positive measurement.
- **Documentation that overstates:** tell us where a page claims more than the code does.
- **An open design question:** how should a guard tell a late acknowledgement from valid present authority after
  revocation? One option is an authorization epoch that revocation increments, carried by every side-effecting request.
  Counterexamples welcome.