# Privacy

This agent runs on employees' machines. What it reads is a product decision, not an implementation
detail, so it is written down here and enforced in the code.

---

## The rule

**The agent reports facts about the MACHINE, never about the person using it.**

It does not read the signed-in user, the session, the console owner, or any mail address. There is
no configuration flag that turns that on, and no field on the wire that could carry it. Attributing
a device to a person is something an administrator does inside Merlin, later, by hand.

This is a *structural* property rather than a setting, and that distinction is the whole point: the
answer to "can it see what I'm doing?" is not "it is currently configured not to" — it is "it never
asks".

It is enforced three ways:

1. No collection manifest — Windows, macOS or Linux — contains a query for a user identity.
2. Every query that goes near a user field names the columns it wants, so the others are never
   returned to the agent at all. There are three such queries, and the restriction is enforced by
   the query rather than by the agent remembering to ignore what it was sent:
   - the Windows Entra join info, whose registry key also holds user-identifying values;
   - `disk_encryption` on **macOS and Linux**, which also carries `uid` and `user_uuid` — the
     person who unlocked the volume;
   - `screenlock` and one `preferences` key on macOS, which osquery resolves from the console
     user's own preferences and returns with no username, uid or session attached. The agent runs
     that one fixed query inside the console user's session, identified only by the console's
     numeric uid, which is used for the command and never logged, stored or sent.
3. An architecture test in the Merlin repository fails the build if any wire contract gains a
   member named for a session, user, owner or email.

---

## What is collected

Signals a platform cannot expose at machine scope are simply not collected there, and Merlin shows
them as *not observed*. [collection-manifest.md](collection-manifest.md) lists every gap.

| Signal | Why | Annex A | Windows | macOS | Linux |
|---|---|---|---|---|---|
| Hostname, serial, manufacturer, model, chassis | Identify the machine; reconcile with the asset register | A.5.9 | ✓ | ✓ | ✓ |
| OS name, version, build, edition | Vendor support and patch state | A.8.8, A.8.19 | ✓ | ✓ | ✓ |
| Disk encryption | Lost-laptop protection | A.8.24, A.5.33 | per volume | whole machine | whole machine |
| Antimalware product and status | Malware protection | A.8.7 | ✓ | Gatekeeper only | — |
| Firewall state | Host network control | A.8.20, A.8.21 | per profile | ✓ | ✓ |
| Screen-lock inactivity timeout | Clear screen | A.7.7 | ✓ | ✓ | — |
| Verified boot, security processor | Platform integrity | A.8.1, A.8.9 | Secure Boot, TPM | SIP, Secure Enclave | Secure Boot, TPM |
| Last update installed | Patch currency | A.8.8 | ✓ | — | proxy |
| Local administrator account names | Privileged access | A.8.2 | ✓ | ✓ | ✓ |
| Local password policy (minimum length, lockout) | Authentication | A.5.17, A.8.5 | ✓ | where set | ✓ |
| System volume free space | Capacity | A.8.6 | ✓ | ✓ | ✓ |
| Entra device and tenant id (where joined) | Fleet-coverage join key | A.5.9 | ✓ | — | — |
| Which agent and updater version this machine runs, and how the last self-update ended | So a fleet that has stopped updating itself is visible, and a failed update is never silent | A.8.8 | ✓ | ✓ | ✓ |
| Installed software: name, version, publisher — **kept only where the deployment has switched it on** | Check installed software against the organisation's approved list | A.8.19 | ✓ | no publisher | no publisher on Debian |

The last row is about the SOFTWARE, not about you: two version strings and one word — `Succeeded`,
`Failed` or `Reverted` — describing what happened the last time one component replaced the other.

## Where it goes

Reports go to your organisation's own Merlin deployment, at the address recorded in `state.json`
and shown by `merlin-agent status`. Nothing is sent anywhere else.

There is one other outbound destination, and it is worth stating plainly because it is new: to
update itself the agent downloads a release package from **`github.com`** (which redirects to one
of GitHub's own asset hosts), the public home of this open-source project. That request carries
no report and nothing about you or your machine — it is an ordinary file download of a published
release. The list of hosts a package may come from is compiled into the binary, so neither your
Merlin deployment nor anyone able to answer for it can point this at somewhere else, and the file
is checked against a SHA-256 fingerprint before anything is run.

## What is not collected

**And no setting adds any of it:**

- who is signed in, the session, or any mail address
- file names, paths or contents
- browser history, bookmarks or extensions
- keystrokes, screenshots or screen contents
- document titles
- network traffic, DNS queries or visited hosts
- process command lines
- geolocation

## Software inventory

A list of everything installed on a machine says a good deal about whoever uses it, so it is
handled differently from every other reading.

- **It is three columns and nothing else**: the program's name, its version and, where the platform
  records one as a company, its publisher. No install path (an app under a home folder names its
  owner), no install date, no uninstall command, no per-user attribution, and on Debian-family
  Linux no package maintainer (often a person's name and mail address). The query packs select only
  those columns, so the rest never reach the agent.
- **Windows** reads the Add/Remove Programs list (osquery `programs`), which includes programs
  installed for a single user from that user's registry hive — the program is listed, the person
  is not. **macOS** reads application bundles (`apps`) with no publisher, because a bundle has none.
  **Linux** reads the installed `deb` or `rpm` packages, sending an RPM's vendor (the distributor)
  as its publisher.
- **The list never leaves a machine unless a Merlin Administrator has switched software inventory
  on.** It is **off by default**. Each time Merlin accepts a report it answers with one yes-or-no —
  whether this deployment keeps software lists — and the agent remembers it. Until it has been told
  yes, the agent does not run the inventory queries at all: the list is not read on the machine,
  let alone sent. Anything other than a clear yes, including an older Merlin that never answers,
  counts as no.
- **A machine recorded in Merlin as a personal device answers no by default**, even with inventory
  switched on, so its software list is not read; an administrator can still turn it on or off for
  that one machine.
- **A change takes effect one report late.** Switched on, a machine first reads its list on the
  report after the one that brought the news; switched off, it may send one more list before it
  hears. Merlin drops any list that arrives while inventory is off — it is not stored, and it is
  removed from the copy of the report Merlin keeps — and switching off deletes every list already
  held.
- **That answer is the only setting a server sends a machine, and it can only switch reading OFF.**
  It names no query and no action; see [protocol.md](protocol.md). `merlin-agent manifest` marks the
  inventory queries as run only while the switch is on.

---

## The one item worth arguing about

**Local administrator account names.** These are the only person-shaped values the agent sends.

They are on the right side of the rule: they are *local account* names — machine configuration —
not the identity of whoever is signed in. And A.8.2 is materially weaker without them, because a
count tells an administrator there are four local administrators but not that one of them is
unexpected, which is the entire point of looking.

On Linux this means two queries rather than one — group membership *and* any account holding uid 0,
because a second root account is the more serious finding of the pair and belongs to no group.

They are flagged here, and in every manifest, rather than buried. Dropping to a count-only form is a
one-line change to the query pack for a deployment that prefers it.

---

## Seeing it for yourself

On any machine with the agent installed:

```
merlin-agent status              # the exact payload last sent, verbatim
merlin-agent status --manifest   # every query the agent runs, on this platform
```

The manifest command also lists the handful of readings taken outside osquery, because a list
covering only the query packs would understate what the agent touches.

The manifest is a list of SQL. Paste any of it into `osqueryi` and you will get identical output.
That is deliberately stronger than "read the source and trust it" — it is checkable by somebody who
does not read C#.

---

## For the organisation deploying this

Two things worth doing before rollout, neither of which the software can do for you:

- **Tell people it is being installed, and what it reads.** This page is written to be forwarded.
- **Record the lawful basis.** In most jurisdictions endpoint security monitoring of corporate
  devices rests on legitimate interests, and the assessment is materially easier when the collection
  boundary is this narrow and this checkable. Merlin's Privacy module is where that record belongs.
