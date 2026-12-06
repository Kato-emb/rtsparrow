# Agent and contributor rules

Conventions that no lint, compiler check, or CI job can detect. What those
catch is left to them.

# Specifications

* Do not cite as a requirement: an erratum that is not Verified, an Internet-Draft, an Informational RFC, a section its RFC declares informative, or example code.
* Never commit a copy of a specification, and quote no more of a section than a doc comment needs.

# General

* Prefer clarity to speed. The only exception is code that runs once per packet — RTP and RTCP parsing, what a state machine does with each RTP packet, the framing decoder — and only when a benchmark in `benches/` shows the gain. Record why the obvious version was not taken in a `//` comment, and put the before-and-after measurements and how they were taken in the PR description.
* Relax a lint at the narrowest site that needs it, and call it out in the PR description. Never copy the workspace lint table into a crate to change one lint.
* Where code indexes, narrows an integer, or does arithmetic on the strength of a relation that no signature shows — an invariant its type keeps, a bound a mask gives — do not return a made-up value for the case that cannot occur, a fallback or a saturated or wrapped result: that hides a broken relation. Index, or convert or compute with a `checked_` method, with `expect` and a message that says what should hold, under an `#[expect]` whose `reason` names what keeps the relation. A panic that cannot occur gets no `# Panics` section. Where the relation is a type's invariant, write this only in a method of that type; where it is a precondition of a method, write it in that method, state the precondition in its doc, and check it in the caller.
* Do not write what `core` or `alloc` already provides.
* Do not create a new file to add functionality; a new logical component may take a new module.
* When a module passes 500 LoC, excluding tests, consider splitting it into child modules by component: it likely holds more than one.
* When extracting or rewriting code, do not leave its tests, its module and type docs, or its Why-not comments behind: move them with it, so the invariants stay next to the code that owns them.
* Do not create small helpers called from only one place. Split code along component boundaries, not by line count.
* Put a check that is specific to this repository in `xtask`, in Rust. Do not write its logic in a shell script or in a workflow: CI sets up the environment and calls the command a contributor runs locally.

# Modules and visibility

* Put the code of one responsibility in a function of that responsibility's module, and have callers only call it. Code that is the caller's responsibility stays in the caller.
* Widen `pub(crate)`, `pub(super)`, or a field's visibility only for a module that needs the item to do its own job. Do not widen it to keep a change small: move the item, or the code that uses it, to the module that owns the responsibility.
* A function takes only the values it uses, in general types: integers, values the specification defines, its own module's types. It does not take a value it reads only part of, or a type that belongs to its caller.
* A child module is a part of its parent, and the parent is the layer above its children. The parent holds what combines the children, and no part that sits beside them. A child may depend on a type the parent holds for all its children, such as `Error`, but not on the parent's implementation.

# Input

* Interpret each piece of input once, at the boundary, into a type. Pass that type onward, and do not interpret the same bytes a second time.
* Decode a structure of fixed length into a `Copy` value that owns its fields; do not read it through a view that borrows the input. Only data whose length the input gives — a payload, the data of a header extension — borrows the input, in a value that lives only for the call that takes it: what `decode` returns, and what a `handle_*` method returns directly. What outlives the call — the state of a state machine, and what a `poll_*` method returns later — owns its data, copying only what it keeps, at the point where it keeps it.
* Do not size an allocation, or bound a loop, by a value read from the input without a limit, by count and by bytes. Where the syntax bounds the value, use that bound (an interleaved frame is at most 65535 bytes). Make the limit a setting only where the syntax does not bound it (`Content-Length`, the number of sources in a session).
* Accept input the specification forbids only as a deviation that has a test named for it, and keep the value as found; a field the specification gives no meaning is not kept, so reading and writing again need not reproduce it. A length or count that contradicts the bytes present is always an error. Construct and write only what the specification allows, or a deviation kept as found.
* Do not write what this crate's own reader would refuse.
* Do not drop an element the reader does not understand — an RTSP method or header, an SDP attribute, an RTCP packet type, an RTP header extension: keep its bytes, so a round trip writes it back.
* Do not store a field whose value follows from the rest of the structure — a count of items, a length, a bit that tells whether a part is present. Derive it where it is read or written, so that a value whose parts contradict each other cannot be built.
* Do not expose as a bare integer or slice what the specification leaves to a profile — the first 16 bits and the data of a header extension, profile-specific extensions. Give it a named type that holds the invariants the specification does state, and no interpretation.

# Types and errors

* A value type — a domain value, a newtype, a settings type, an error — derives `Debug`, `Clone`, `PartialEq`, and `Eq`; `Hash` where its fields allow; and `Copy` for a newtype or a small struct of plain fields. Implement `Default` for a domain value only when the specification defines its default; a settings type may implement it when none of its fields is required.
* Where a derived `Debug` would print borrowed bytes raw — a view over its input, bytes that the specification defines as text — implement `Debug` by hand: print what the accessors return, text as text, and a length in place of bytes the crate does not interpret.
* A state machine the caller drives derives only `Debug` and `Clone`: equality would have to mean "the same outputs from here on", a hand-written contract that breaks easily.
* `Debug` of a type that holds a credential does not print it.
* A field whose value range the specification leaves open or reserves — an RTP payload type, an RTCP packet type, an RTSP method or status code, a NAL unit type — is a newtype over the integer or string, with the known values as associated constants: an enum breaks every `match` when a revision adds a value. A closed set this crate itself defines is an enum.
* An integer newtype is read with `get` and implements the conversion trait: `From` when every value is valid, `TryFrom` when only some are. Add `const fn new` only when it must be built in a const context, with the same check as `TryFrom`.
* A value type that can fail to build only on an out-of-range value returns its own error struct. The struct holds the value that was given, unless only one value is out of range and the name of the struct states it (`ClockRateZero`). Parsing returns one `Error` enum per module, read with its path (`rtcp::Error`).
* Every error type implements `core::error::Error`. Its `Display` text starts in lowercase, names the field and the value found, and has no trailing punctuation. It does not repeat the text of the error that `source` returns.

# State machines

* Represent what distinguishes one state from another as a type: an enum with one variant per state, each holding the values that exist only in that state. Do not encode it in `bool` or `Option` fields that the code checks for validity; an invalid combination must not be expressible. Data that exists in every state stays in fields beside the enum, and independent concerns are separate state machines, not one enum.
* Decide each transition — the next state, the amount consumed, the events emitted — in one place per pair of state and observation, so that the transition table can be read from the code. Where the input does not already name what was observed, classify it first in a pure function that reports the observation and not the transition.
* A function that drives a state machine reports its outcome as an enum whose variants name the outcome, not as a `bool` or an `Option<bool>`. Only predicates (`is_`, `has_`) return `bool`.
* The interface of a state machine the caller drives is a method that takes input (`handle_*`: it returns no output and takes no callback or sink) and a method that takes out one output (`poll_*`: `None` when there is none). A part that yields at most one output per input returns it from the input method. A parse that keeps no state is a function.
* Every queue and buffer a state machine holds has a bound, and what happens at the bound is defined.
* What the peer does wrong — a malformed packet, an unexpected response, a timeout — is a rejection value or an event. It never shares an error type with a call the caller should not have made.
* A loss or a closed connection is an input, passed by its own method, and the end of input is passed by `finish`. Do not add a method that starts over (`reset`, `restart`): the caller builds a new value.
* Do not add a field that can be derived from other fields: a cache, a copy of a map key, a queue length, a deferred flag. Add one only when a benchmark shows the derivation costs in per-packet code; put the numbers in the PR description, and a Why-not naming the rejected alternative in a `//` comment on the field.

# Tests

* Fix a bug by first adding the test that reproduces it.
* A fuzz finding becomes a unit test that holds the minimized input; the fuzz artifact itself is not committed.
* Do not rely on round trips alone: a symmetric mistake in reading and writing cancels out. Check reading against bytes an independent implementation wrote, and writing against what an independent implementation reads.
* Take test data for packets, messages, and streams from a capture, from the output of an independent implementation, or from an example in a specification. Commit the bytes, with a note of where they came from. Do not produce them with this repository's own encoders. A capture may be altered to add loss or damage; keep the procedure in the repository.
* Do not commit a capture that carries a real credential, the address or serial number of a real device, or media of a real scene. Capture against a test setup instead.
* A unit test of parsing may build, in a helper inside the test, input that no real sender emits: an out-of-range value, a truncated packet. Where the helper and the parser can share a mistake — a length counted in 32-bit words, a Digest response, base64 — check that part separately against a capture, an independent implementation, or an example in a specification.
* Use a golden, a pinned expected output, only for what an independent implementation cannot judge: the sequence of events across loss, reordering, a closed connection, or truncated input. Check the fields of a packet or message with an independent tool.
* Unit tests live in `#[cfg(test)] mod tests` in the file they test.
* Do not compare fields one by one; compare whole objects.
* Do not add tests for values that are statically defined.
* When logic is removed, delete its tests; do not add a test asserting that the removed behavior is absent.
* State the behavior, not the mechanics of exercising the code, in a test's name and body, so that the test reads as an executable specification.

# Comments

Each kind of information lives in one place: How in code, What in tests and doc
comments (`///`, `//!`), Why in the PR description, Why not in `//` comments.

* Write comments in English, in the terms of the specification verbatim (`synchronization source`, `sender report`, `interleaved binary data`), never a synonym.
* Do not summarize what the code does in a `//` comment. A `//` comment records only Why not: why an obvious-looking alternative was rejected, why a non-obvious workaround is required, or which pitfall is being avoided. A doctest is exempt: mark its sections with one-line `// ...` comments, as the standard library does.
* Write a Why-not only when the alternative looks plainly better than the code and no lint, test, or compiler error would stop someone from switching to it.
* Do not put measurements, counts, or sizes in a Why-not: a change next to it makes them false, so they go in the PR description. A bound or ordering that correctness depends on may be stated as a relation.
* Where a branch's correctness or a loop's termination depends on a numeric relation — a minimum buffer length, the distance at which a sequence number wraps — state that relation as a Why-not at the code that depends on it.
* A doc comment states the public contract, what a caller may rely on, and no Why not. For a state machine the caller drives, the contract includes the order in which its methods may be called, what happens when a queue or buffer is full, whether it can be used after an error, and when its output ends.
* A doc comment's summary line is one sentence and ends with a period.
* `// TODO(...)` and `// FIXME(...)` are exempt from the Why-not rule.
* Do not give as a reason a document the reader cannot open: a design note kept outside this repository, a conversation, another repository. A reason rests on a specification, or is written out where it is used.

# Naming

Public names take their vocabulary from the specification that defines the
structure, so that a user who knows the specification can navigate the API
without translation.

* A type that models a structure in a specification takes the specification's name for it, spelled out, in CamelCase: `SenderReport`, `ReceptionReportBlock`.
* A field, and the accessor that returns it, takes the name the specification's prose gives it, in snake_case and not shortened: `sequence_number`, `fraction_lost`, `network_type`. The token a diagram or grammar uses for it (`PT`, `CC`, `nettype`) is not the name.
* A type or field carries a `#[doc(alias)]` for every other name the specification gives it — an abbreviation, a grammar token — so that rustdoc search finds it by any of them.
* Where the specification has no term, or its term collides with Rust, build the closest compound from the specification's vocabulary. Never rename a concept of the specification with a synonym.
* Do not abbreviate variable names: `queue`, not `q`. The exceptions are the initialisms the specification uses as the name itself, such as SSRC, CSRC, CNAME, SDES, and NAL. An initialism names what the specification defines it as: SSRC is the synchronization source, so the type of its 32-bit identifier is named for the SSRC identifier. Where the specification gives both a name and an abbreviation, as in "payload type (PT)", use the name.
* A method the specification does not name follows the Rust API Guidelines: `as_`/`to_`/`into_` by cost and ownership (C-CONV), getters without `get_` (C-GETTER), `iter`/`iter_mut`/`into_iter` (C-ITER).
* The same operation has the same name in every crate: `decode` to read a wire format from bytes, and `encoded_len` and `encode` to write it into the caller's buffer; `parse` to read text from a `&str`, with `Display` as its inverse; `into_owned` to detach a borrowed value from its input; `with_*` taking and returning `self` to change a setting.
* The doc comment of a type that models a structure in a specification says in its summary line what the structure is, for a reader who does not know the specification. The next paragraph gives the specification's term and the section, as `RFC 3550 §6.4.1`. The module doc does not repeat the citation, and a `//` comment inside the same item gives the section number alone.

```rust
/// The reception quality of one source, as seen by the sender of the report.
///
/// reception report block, RFC 3550 §6.4.1
pub struct ReceptionReportBlock { /* ... */ }
```

# Pull requests

* A breaking change takes `!` in the title (`feat(rtp)!: ...`), whatever its type. CI cannot tell that a change in behavior is breaking.
* The title's subject is printed in the CHANGELOG as written: say what a user gains, not how it was done.
* The description becomes the commit body on `main`, so it stands alone: it does not point to a document the reader cannot open.

# Rules hygiene

This file is loaded in every agent session. Keep it high-signal.

* Do not edit this file during feature or fix work. When you find a trap that later sessions will hit again, propose a rule under "Proposed additions to AGENTS.md" in the PR description; the reviewer decides. Leave the heading out when there is nothing to propose.
* Do not propose a rule for:
  * what the code states — module layout, data flow, key types, where a file is. It goes stale. A rule is a trap to avoid, not a map to follow.
  * what a lint, the compiler, a test, or CI already catches. The test is whether CI catches the mistake without the rule.
  * what could be detected mechanically but is not yet. Propose the lint or the CI check instead.
* A proposed rule meets all three: it is **non-obvious** (someone who knows the code would still get it wrong), **recurring** (it came up more than once, counting twice within one session), and **specific enough to act on**.
* Editing or clarifying an existing rule is always welcome. A new rule is added only after review, in a pull request of its own that states the reason.
