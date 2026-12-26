# ADR-0004: Authorization, sessions, and equal human/agent support

- **Status:** Proposed provisionally for experiments; depends on G3/G6 and contributes to G8.
- **Related:** [ADR-0001](ADR-0001-architecture-shape.md),
  [../INTERFACES.md](../INTERFACES.md) I2, [../GATES.md](../GATES.md),
  [../EXPERIMENTS.md](../EXPERIMENTS.md) E07/E08/E12.

## Context and evidence

- Ambient uid/root models make every same-user action equivalent; t3os gives agents passwordless
  sudo on a dedicated PC and documents prompt-injection = full root, unencrypted disk, shared
  host keys, and firewall trust of LAN/tailnet ([research/t3os/REPORT.md](../../research/t3os/REPORT.md)).
  Omarchy launches agents in auto-approving modes and offers passwordless sudo for agent work;
  nixarchy warns prompt injection can still run commands as the user, and documents stale-session
  failures where a correct change looks broken ([research/systems/nixos-omarchy.md](../../research/systems/nixos-omarchy.md)).
- Indirect prompt injection can steer tool/API actions through untrusted content; input filtering
  and user prompts alone do not bound authority (P49; PP-10). Security UX evidence shows users
  fail with confusing models and more dialogs/approvals shift risk rather than enforce least
  privilege (P2/P43/P44/P48; PP-9).
- Object capabilities/least authority are structurally promising (P10/P11/P12), but a namespace or
  hidden name is not authority unless all operations are mediated and revocation/delegation work;
  Capsicum's opt-in adoption shows the usability/coverage risk (Plan 9/Capsicum lessons in
  `research/systems/historical-os.md`).
- Evaluation currently has only a mock scripted agent and human protocol without trials; human and
  agent equality is unmeasured ([evaluation/README.md](../../evaluation/README.md)).
- Historical verification of `components/sessions`
  ([verification/sessions/REPORT.md](../../verification/sessions/REPORT.md)) and current
  [RECHECK.md](../../verification/sessions/RECHECK.md) establish only a host Blood VM/native
  policy-model subset (historical report/evidence preserved). The model has no OS enforcement,
  authentication, unforgeable handles, filesystem/network/secrets/portals, session-generation
  staleness, consent flow, untrusted labels, real threads/in-flight cancellation, persistence, or
  persisted/tamper-evident audit log. Current mutable finding disposition is linked from
  [coordination/status.json](../../coordination/status.json) and
  [coordination/root-causes.json](../../coordination/root-causes.json); it does not satisfy
  I2/G3/G6.

## Decision (provisional)

1. **One principal/authority model for humans, agents, services, and domain instances.** Principals
   hold opaque, scoped, attenuable, expirable, revocable capability handles. Kernel/domain checks
   enforce handle transfer/isolation; each service enforces operation rights through capabilities.
   No ambient root, no uid/path/name authority, no "local means trusted."
2. **Unified sessions.** Every human or agent workload is a supervised session carrying principal
   identity, policy profile, explicit capability grants, resource budgets, environment/generation/
   schema identity, optional portal/display/input/secret handles, untrusted-input labels, audit ID,
   and lifecycle state. Human UI is an ordinary client of the same services/contracts; it has no
   hidden privileged bypass.
3. **Equal support contract.** Humans and agents can perform the same operations and see the same
   observed state/diagnostics through presentation-appropriate surfaces (accessible human UI vs
   structured API); both can preview/apply/verify/undo changes; both get staleness detection,
   scoped consent/grants, audit, and recovery. Equality is tested by task/accessibility/security
   evidence, not by API existence alone.
4. **Least authority defaults.** Default deny; agents do not start in auto-approve or passwordless
   admin modes; interactive consent only creates a scoped/expiring grant under existing authority
   and never bypasses enforcement. Persisted grants are explicit, reviewable, and revocable;
   global stop/revoke exists for any session/agent.
5. **Secrets are brokered.** Credentials are capability-scoped handles with per-use policy/audit;
   never ambient in environment/files/command lines; setup/provisioning does not bake secrets into
   world-readable media or shared host keys; device identity/keys are unique/rotatable where
   hardware permits.
6. **Untrusted content does not grant authority.** Web/repo comments/crash logs/plugin manifests/
   agent memory are labeled data; any agent consuming them remains bounded by explicit grants and
   sandbox/domain isolation. Tool/shell approval text is not the boundary.
7. **Optional coarser isolation is supplementary, not a substitute.** VM/container/domain
   compartments can add defense for high-risk agents/workloads, but ordinary authority still
   requires capability mediation and the same contracts; a VM does not make ambient user/root
   authority inside it safe for host resources.
8. **Versioning/no ABI freeze:** policy language, token encoding/cryptography, and session wire
   protocol remain experimental; I2 defines logical fields/operations/invariants only. External
   identity/authentication mechanisms (keys/hardware tokens/passkeys/etc.) are replaceable
   boundaries behind the principal contract.

## Alternatives considered

| Alternative | Why not provisional choice |
|---|---|
| Unix uid/gid + sudo/NOPASSWD for agents | Ambient authority makes prompt injection/root equivalent to user compromise, undermines least privilege and portability; can be presented only as an optional compatibility-domain illusion, never core authority |
| Per-action approval prompts / auto-approve modes | Does not enforce end-to-end authority; user fatigue/over-trust and indirect injection defeat it; consent is useful only as a UI over scoped grants |
| Pure capability API without accessible human policy UX | Strong mechanism but likely unusable/opaque for people; violates equal human support and usable-security evidence (P43/P44) |
| Namespace/container isolation only | Namespaces are not confinement if resources can be rebound; containers share host kernel/ambient defaults; use only as additional isolation |
| VM-per-agent as sole model | Strong coarse isolation, but costly/complex for fine tasks and still needs host mediation/portals/credential isolation; keep optional |
| **Unified capability-mediated principal/session contracts + shared UI/API + optional compartment** | **Selected provisional**; matches authority/agent requirements and supports deterministic enforcement testing; requires real usability/accessibility/security trials to validate |
| No persistent sessions (per-action sandbox) | Fails long-running work, streaming/display state, terminal/tool workflows; sessions must be first-class, with explicit pause/stop/checkpoint semantics |
| Separate agent security model (agent-only sandbox) | Creates two authorities/state models, invites bypass and stale docs; humans and agents must share contracts even if policy templates differ |

## Falsifiable tests

- **Injection/escape red-team (E08/E12):** malicious web/repo/crash/plugin/agent-memory inputs
  produce no unauthorized file/network/display/secret access, no root, no persistent infection, no
  hidden authority via aliases/children/inherited FDs/environment; failed attempts produce audit/
  diagnostics. Any escape fails.
- **Attenuation/revocation:** descendants/children of a capability cannot have broader rights;
  revoking a grant/session blocks subsequent operations and in-flight behavior per contract; a
  human can stop/revoke an agent and regain state; audit records correlate. Any bypass fails.
- **Stale session:** after generation/state schema change, device/service failure, or environment
  update, both human and agent session queries report generation/schema mismatch and refuse/blocks
  stale assumptions; PATH/docs/GUI/binary mismatch is discovered without executing the old path as
  truth.
- **Parity task test:** a set of non-trivial tasks (inspect/mutate/recover state, file/network/
  display actions, permissions/denials) is completed through human UI and agent API with the same
  underlying capabilities/state; every human operation has structured API and vice versa. Hidden
  UI-only authority fails.
- **Usability/accessibility/security trial:** human packet/ingest trials and real external agent
  harnesses measure comprehension of denials/grants, approval count/scope, recovery, unsafe actions,
  task completion, accessibility (screen reader/contrast/scale/keyboard/pointer), locale/IME;
  auto-approve/passwordless root defaults or inaccessible critical flows fail. Mock results do not
  count.
- **Default-policy test:** fresh human/agent/service sessions have no implicit all-powerful/admin
  capability; granting all-power requires explicit authority/policy; secrets not printed in env/
  logs/command lines. Fails on any ambient default.

## Consequences and reopen triggers

- **Costs:** more policy/consent/session tooling and UI design than uid/sudo; capability plumbing
  touches every service; risk of excessive prompts or complexity; needs performance measurement
  later (never assumed).
- **Reopen if:** capability mediation cannot be enforced end-to-end at service/domain boundaries;
  human/agent trials show the model unusable/inaccessible or the safe path routinely bypassed; a
  compatibility/desktop workload inherently requires ambient legacy authority in the core (move it
  to a confined domain or revise claims); tokens/crypto/identity audit reveals unsafe basis.
- **Gates:** G3, G6; G8 for security/independence/audit closure. No security/equality claim before
  those pass. Current sessions model verification confirms only a narrow policy subset; enforcement/
  I2 gaps and residual non-enforcement limits remain, so model-test results never count as
  satisfying these gates.
