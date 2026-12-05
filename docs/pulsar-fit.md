# Does NeuroSign fit Innatera's Pulsar?

**Short answer: the capability fits, the product does not — yet. Keep the two
separate, because mixing them is how this conversation goes badly.**

This document is written to be read by someone at Innatera as much as by us. It
states what is verified, what is inferred, and what we would have to ask them.

---

## 1. What we can now say with numbers

Pulsar's control CPU is an open-source **CV32E40P** (RV32IMC, optional FPU) at up
to **160 MHz**. Our verifier is compiled from freestanding C for baseline
RV32IMC. That is an unusually direct match: no port is required, the instruction
set is the one we target.

Running the gate against a Pulsar-shaped profile (`devices/pulsar.yaml`,
`energy/pulsar-rv32.yaml`):

| Artifact | Algorithm | Instructions | Latency @ 160 MHz | Verdict |
|---|---|---:|---:|---|
| boot_firmware | ML-DSA-44 | 5,203,683 | **32.5 ms** | pass |
| ota_firmware | LMS-SHA256-M32-H10 | 29,850,010 | **186.6 ms** | fail (150 ms budget) |
| model_graph | ML-DSA-44 | 5,203,683 | **32.5 ms** | pass |
| ota_firmware | ML-DSA-44 | 5,203,683 | 32.5 ms | fail (`require_hash_based`) |

Instruction counts are `emulated` — counted by running real firmware on our
tracer, which is gated by a conformance test. **The millisecond figures are those
counts divided by a datasheet clock**, and the energy figures inherit a generic
Cortex-M4-class pJ model, not a Pulsar measurement. Read them as "this is what
the workload costs in work", not "this is what Pulsar will draw".

### The number that actually matters to them

Pulsar's headline is **400–600 µW** for continuous sensing. At 500 µW a device
draws about **43 J/day**. Verifying an ML-DSA-44 signature at boot, five times a
day, costs roughly **118–205 µJ/day** under our model — **0.0003–0.0005% of the
daily energy budget**.

That is the pitch in one line: *post-quantum boot verification is not a power
problem on your part. The obstacle is latency and where the trust anchor lives.*

And the latency is fine: 32.5 ms to verify an ML-DSA-44 signature, once, at boot,
on a 160 MHz core. For a device that has just been powered on, that is
unnoticeable. It is 12× faster than the same check on the 16 MHz core we
originally profiled.

**What it is not:** free. 2,420 bytes of signature and 1,312 bytes of public key
per update is real traffic for a BLE-connected hearable. LMS, the hash-based
scheme a CNSA-2.0-style policy would prefer, needs **29.8 million instructions**
and misses a 150 ms boot budget at this clock.

---

## 2. Where the real problem is

Pulsar has **no on-chip nonvolatile memory**. Designs use an external flash
device over QSPI.

That single fact shapes the security story:

- The code image and any model blob sit in a **separate, readable chip**. An
  attacker can clip an SOIC-8 flash in-circuit and read it without touching the
  MCU.
- Verification therefore has to be **software on the RISC-V core**, because there
  is no boot ROM that can check the image before anything executes.
- The thing doing the verifying and the thing being verified live in the same
  external flash.

Compare an MCU with embedded flash plus a secure boot ROM: there the root of
trust is immutable. Here it is a function in the image.

**This is exactly the gap NeuroSign was built around** — a verifier small enough
(1,676 B peak stack, 9,362 B code) to sit in a boot path, plus a way for a
customer to *prove* the model and firmware they loaded are authentic, without
Innatera shipping a hardware change.

### What we do not know and must ask

I could not find public documentation for any of these, and I will not guess in
front of them:

1. **Is there a secure boot mechanism, key store, or read-out protection on
   Pulsar?** No public evidence either way. If one exists, most of the framing
   above is wrong and the conversation changes completely.
2. **How much of the 384 KB SRAM can the control CPU actually use?** 128 KB is
   documented as CNN-dedicated and 32 KB as retention. Our verifier peak is
   1,676 B stack and 28,848 B static — it fits in almost any partitioning, but
   "almost any" is not a number.
3. **Does Spine let a customer replace or hook the boot path**, or link their own
   crypto into the generated application? Talamo compiles a pipeline to C source
   with a "standard MCU programming workflow", which *suggests* yes. Suggests is
   not yes.
4. **Are analog-configured model weights protected at rest?** Pulsar's compute is
   a mixed-signal neuron-synapse array. Weights are programmed into analog
   elements, but the model definition has to arrive from somewhere — presumably
   the external flash. Whether a stolen model is a business risk for their
   customers is a question for them, and it is a stronger wedge than firmware
   signing if the answer is "yes, and we have no protection".
5. **Is the flash bus encrypted?** See 1.

---

## 3. How to pitch it

Do not open with "PQC". Open with the thing they cannot do today.

### Angle A — the differentiator against BrainChip and SynSense

Their competition ships dev kits and model zoos. Nobody in the event-driven
sensor space has an answer to *"prove to my auditor that the model running on
this doorbell is the one I shipped."* For consumer presence detection that is a
nice-to-have. For the industrial and automotive customers Pulsar is explicitly
targeting — predictive maintenance, -40 to 125 °C parts — it becomes a
procurement question.

Lead with: **neural accelerators have no story for proving what's loaded into
them. We built the small one, and it already runs on your ISA.**

### Angle B — EU Cyber Resilience Act

Innatera is a Delft spin-off selling into the EU. The CRA puts secure-update and
vulnerability-handling obligations on products with digital elements, and
post-quantum migration is the obvious horizon problem for devices with 10-year
field lives. An EU vendor that can hand a customer a signed, append-only record
of "this firmware passed these budgets under this policy" is answering a question
their customers will be asked.

This is the angle that gets a meeting with a VP of Product rather than an
engineer, and it is the one I would lead with if the contact is commercial.

### Angle C — the honest engineering one

"Your power budget is 400 µW and everyone tells you PQC is too expensive. It
isn't: a full ML-DSA-44 verify is ~0.0005% of your daily energy. Here is the
instruction count, here is the tracer conformance test that makes the count
trustworthy, here is the trade-off against hash-based schemes. Argue with the
numbers, they're in the repo."

Engineers respond to "here is my measurement and here is how I know my measuring
instrument is right". That is the whole reason the conformance gate exists.

### What not to say

- Do not claim we measured Pulsar. We measured a tracer. Say so first; it buys
  credibility for everything after.
- Do not present this as a product for sale. It is a working measurement and a
  proposed collaboration. At this stage it is a 3-person-week integration, not a
  vendor relationship.
- Do not lead with the LMS result. "The scheme your policy probably requires is
  6× slower" is a second-meeting fact, not an opener.

---

## 4. Getting access to the SDK

Concretely, and this part is genuinely open — no gatekeeping:

1. **Register at [developer.innatera.com](https://developer.innatera.com/register).**
   Free, no approval queue mentioned in their launch material. This is the
   Developer Program they announced 5 Nov 2026. It gives you Talamo and Spine
   plus docs and examples.
2. **The SDK has two halves** — know which one you need:
   - **Talamo** — Python/PyTorch. Build and train SNN pipelines, quantize,
     compile to C source, simulate. This is where `ns.measure` would sit if we
     wanted to model an SNN's compute cost.
   - **Spine** — the embedded toolchain and firmware that actually runs on
     Pulsar. *This* is the one that matters for us, because boot-path and C
     linking questions live here.
3. **Hardware**: Pulsar EVKs (IgnisCore processing module + SensForge sensor
   board) are sold through **DigiKey**, starting in the EU from Nov 2026 with
   wider rollout "by end of 2026".
4. **For India specifically**: **VLSI EXPERT** is listed as an official Innatera
   partner covering India and South Asia, supplying EVKs, lab bundles and
   training. That is a far faster route from Nanded than an EU DigiKey order,
   and it is also a warm introduction — they run Innatera workshops and would
   know who to talk to.

Practical suggestion: register for the portal **before** writing to anyone. Then
the first message is "we already have your SDK and here is an artefact produced
with it", which is a completely different conversation from "please give us
access".

---

## 5. Honest assessment of the fit

| Dimension | Assessment |
|---|---|
| ISA compatibility | **Strong.** CV32E40P is RV32IMC; our firmware targets exactly that. |
| Verifier size | **Strong.** 1,676 B stack, 9,362 B code. Fits a boot path. |
| Latency | **Adequate at boot.** 32.5 ms for ML-DSA-44. Not adequate for a hash-based scheme on a tight boot budget. |
| Energy | **Negligible** under our model, and that model is the weakest link. |
| Trust anchor | **The real question.** External flash with no known secure boot means software-only verification. Good for us, bad for them. |
| Product readiness | **Weak.** This is a research-grade tool with good engineering discipline, not an integrable SDK component. |
| Commercial readiness | **Weak.** No company, no contract vehicle, no support commitment. |

**The honest summary: we have a credible technical answer to a problem they may
not have prioritised, on hardware we have never touched, from a person with no
commercial track record.** The way this becomes real is not a pitch deck. It is:
register for the portal, get an EVK, port the verifier to actually run on Pulsar,
and publish the first honest measurement of PQC boot verification on neuromorphic
hardware. That artefact does the selling.

If the port produces 32 ms on real silicon, that is a genuinely novel result and
Innatera will want to talk about it. If it produces 300 ms because the CV32E40P
is slower per instruction than our model assumes, that is *also* a publishable,
useful result — and we should be the ones who find it.

---

## Status of the numbers in this document

| Claim | Evidence |
|---|---|
| Instruction counts, stack, code size | `emulated` — tracer, conformance-gated |
| Latency in ms | `emulated` counts ÷ 160 MHz datasheet clock |
| Energy in µJ | `modeled` — generic Cortex-M4-class pJ model, **not Pulsar** |
| Pulsar specs (clock, SRAM, flash, ISA) | vendor public documentation |
| Absence of secure boot | **not verified** — absence of public documentation only |
| SDK availability, DigiKey, VLSI EXPERT | vendor press material, Nov 2026 |

Nothing in this document is a silicon measurement, and no part of it should be
quoted as one.
