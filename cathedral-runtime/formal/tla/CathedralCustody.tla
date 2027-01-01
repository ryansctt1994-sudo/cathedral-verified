--------------------------- MODULE CathedralCustody ---------------------------
(* C-CUSTODY-001: single-holder history rewriting.
   The adversary holds the core store, the local anchor store AND their keys (single-holder custody). It can restore
   any earlier (core, anchor) snapshot pair, or replace the history with a different one of any length, re-signing
   anchor checkpoints. It does NOT control the witness. The witness may be unreachable at times (an append is then
   only LOCALLY_COMMITTED). `Open` is the core's startup check.
   USE_WITNESS = FALSE models MVP-001 custody (local anchor only). *)
EXTENDS Naturals, Sequences

CONSTANTS MaxLen, USE_WITNESS

VARIABLES hist,      \* local ledger: sequence of heads ("h" honest, "x" forged)
          anchor,    \* local anchor checkpoint <<seq, head>>
          wit,       \* the witness's recorded history (append-only, only the witness changes it)
          honest,    \* the longest honest history ever committed (ghost, for the properties)
          snaps,     \* every (hist, anchor) pair that ever existed (what the adversary can restore)
          opened     \* the last Open succeeded
vars == <<hist, anchor, wit, honest, snaps, opened>>

Last(s) == IF s = << >> THEN "genesis" ELSE s[Len(s)]
IsPrefix(p, s) == Len(p) <= Len(s) /\ SubSeq(s, 1, Len(p)) = p
AnchorAt(s, a) == IF a[1] = 0 THEN TRUE ELSE a[1] <= Len(s) /\ s[a[1]] = a[2]

Init == hist = << >> /\ anchor = <<0, "genesis">> /\ wit = << >> /\ honest = << >> /\ snaps = {<< << >>, <<0, "genesis">> >>} /\ opened = TRUE

\* honest commit; the anchor and the witness may or may not receive it (crash / unreachable)
Commit == /\ opened /\ Len(hist) < MaxLen /\ hist = honest
          /\ hist' = Append(hist, "h") /\ honest' = hist'
          /\ \E anc \in BOOLEAN, w \in BOOLEAN :
               /\ anchor' = IF anc THEN <<Len(hist'), "h">> ELSE anchor
               /\ wit' = IF USE_WITNESS /\ w /\ IsPrefix(wit, hist') THEN hist' ELSE wit
          /\ snaps' = snaps \cup {<<hist', anchor'>>}
          /\ UNCHANGED opened

\* adversary: restore any earlier pair (core-only, anchor-only and combined rollback are all instances)
Restore == /\ \E s \in snaps, t \in snaps, both \in BOOLEAN :
                hist' = s[1] /\ anchor' = IF both THEN s[2] ELSE t[2]
           /\ opened' = FALSE /\ UNCHANGED <<wit, honest, snaps>>
\* adversary: replace the history with a forged one of length n and re-sign the anchor (holds the anchor key)
Replace == /\ \E n \in 1..MaxLen :
                /\ hist' = [i \in 1..n |-> "x"]
                /\ anchor' = <<n, "x">>
           /\ opened' = FALSE /\ UNCHANGED <<wit, honest, snaps>>

\* startup check (Core::open / open_witnessed); a successful open re-anchors and re-syncs the witness
Open == /\ ~opened
        /\ LET ok == /\ anchor[1] <= Len(hist) /\ AnchorAt(hist, anchor)
                     /\ (USE_WITNESS => IsPrefix(wit, hist)) IN
           /\ opened' = ok
           /\ anchor' = IF ok THEN <<Len(hist), Last(hist)>> ELSE anchor
           /\ honest' = IF ok /\ IsPrefix(honest, hist) THEN hist ELSE honest
        /\ UNCHANGED <<hist, wit, snaps>>

Next == Commit \/ Restore \/ Replace \/ Open
Spec == Init /\ [][Next]_vars

\* What the witness guarantees: an accepted store never loses or rewrites a WITNESSED position.
WitnessedPrefixPreserved == opened => IsPrefix(wit, hist)
\* The stronger goal: an accepted store never loses any HONEST position. Expected to FAIL even with the witness when
\* the witness was unreachable for the lost suffix (only the witnessed prefix is protected) - a stated limit.
HonestHistoryPreserved == opened => IsPrefix(honest, hist)
==============================================================================
