---------------------------- MODULE CathedralGate ----------------------------
(* C-GATE-001: veto / revocation vs. protected commit.
   Models the MVP-002 core: every write (commit, veto, revocation) is a SQLite BEGIN IMMEDIATE transaction, i.e. it
   holds one write lock; its position in `ledger` is its linearization order.
   DEFECT = TRUE models the original design (Weaver_Os 08161b2, and the `defect-gate001` build): veto and revocation
   are read BEFORE the commit transaction; only consumption is re-checked under the lock.
   Crash = the committer dies while holding the lock: SQLite rolls the transaction back (nothing appended). *)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Committers,      \* each committer holds its own grant (grant id = committer id)
          MaxToggles,      \* bound on veto engage/release controls
          DEFECT           \* TRUE = check-then-commit (the race); FALSE = check inside the commit transaction

VARIABLES lock, veto, toggles, revoked, consumed, ledger, pc
vars == <<lock, veto, toggles, revoked, consumed, ledger, pc>>
NONE == "none"

Init == /\ lock = NONE /\ veto = FALSE /\ toggles = 0 /\ revoked = {} /\ consumed = {}
        /\ ledger = << >> /\ pc = [c \in Committers |-> "start"]

\* ---- committer, correct design: take the lock first, decide under it
Begin(c) == /\ ~DEFECT /\ pc[c] = "start" /\ lock = NONE
            /\ lock' = c /\ pc' = [pc EXCEPT ![c] = "locked"]
            /\ UNCHANGED <<veto, toggles, revoked, consumed, ledger>>

\* ---- committer, defective design: decide veto/revocation without the lock, then take it
Precheck(c) == /\ DEFECT /\ pc[c] = "start"
               /\ pc' = [pc EXCEPT ![c] = IF veto \/ c \in revoked THEN "refused" ELSE "prechecked"]
               /\ UNCHANGED <<lock, veto, toggles, revoked, consumed, ledger>>
BeginLate(c) == /\ DEFECT /\ pc[c] = "prechecked" /\ lock = NONE
                /\ lock' = c /\ pc' = [pc EXCEPT ![c] = "locked"]
                /\ UNCHANGED <<veto, toggles, revoked, consumed, ledger>>

\* ---- decision + commit, inside the transaction
Decide(c) == /\ pc[c] = "locked" /\ lock = c
             /\ LET refuse == (~DEFECT /\ (veto \/ c \in revoked)) \/ c \in consumed IN
                IF refuse
                THEN /\ pc' = [pc EXCEPT ![c] = "refused"] /\ UNCHANGED <<ledger, consumed>>
                ELSE /\ ledger' = Append(ledger, [kind |-> "T", g |-> c])
                     /\ consumed' = consumed \cup {c}
                     /\ pc' = [pc EXCEPT ![c] = "done"]
             /\ lock' = NONE
             /\ UNCHANGED <<veto, toggles, revoked>>

\* ---- crash inside the transaction: rolled back, the committer may retry from the start
Crash(c) == /\ pc[c] = "locked" /\ lock = c
            /\ lock' = NONE /\ pc' = [pc EXCEPT ![c] = "start"]
            /\ UNCHANGED <<veto, toggles, revoked, consumed, ledger>>

\* ---- controls: each is its own short write transaction (atomic step under the lock)
SetVeto(on) == /\ lock = NONE /\ toggles < MaxToggles /\ veto # on
               /\ veto' = on /\ toggles' = toggles + 1
               /\ ledger' = Append(ledger, [kind |-> "V", on |-> on])
               /\ UNCHANGED <<lock, revoked, consumed, pc>>
Revoke(c) == /\ lock = NONE /\ c \notin revoked
             /\ revoked' = revoked \cup {c}
             /\ ledger' = Append(ledger, [kind |-> "R", g |-> c])
             /\ UNCHANGED <<lock, veto, toggles, consumed, pc>>

Next == \/ \E c \in Committers : Begin(c) \/ Precheck(c) \/ BeginLate(c) \/ Decide(c) \/ Crash(c) \/ Revoke(c)
        \/ \E on \in BOOLEAN : SetVeto(on)

Spec == Init /\ [][Next]_vars

\* ---- replay semantics (what the verifiers check): authority state at ledger position i
VetoAt(i) == LET vs == {j \in 1..(i-1) : ledger[j].kind = "V"} IN
             IF vs = {} THEN FALSE ELSE ledger[CHOOSE j \in vs : \A k \in vs : k <= j].on
RevokedBefore(i, g) == \E j \in 1..(i-1) : ledger[j].kind = "R" /\ ledger[j].g = g

\* SAFETY: no transition sits at a ledger position where the veto was engaged or its grant already revoked.
NoCommitUnderEffectiveVeto == \A i \in 1..Len(ledger) : ledger[i].kind = "T" => ~VetoAt(i)
NoCommitAfterRevocation    == \A i \in 1..Len(ledger) : ledger[i].kind = "T" => ~RevokedBefore(i, ledger[i].g)
NoGrantReuse == \A i, j \in 1..Len(ledger) : (i # j /\ ledger[i].kind = "T" /\ ledger[j].kind = "T") => ledger[i].g # ledger[j].g
LockExclusive == lock = NONE \/ pc[lock] = "locked"
Safety == NoCommitUnderEffectiveVeto /\ NoCommitAfterRevocation /\ NoGrantReuse /\ LockExclusive

\* NON-VACUITY probes: each is EXPECTED TO BE VIOLATED (the model can commit, can commit after a veto release,
\* and can refuse because of a veto), so the safety result is not an artefact of a model that never commits.
NeverCommits == \A i \in 1..Len(ledger) : ledger[i].kind # "T"
NeverCommitsAfterRelease == ~\E i, j \in 1..Len(ledger) : i < j /\ ledger[i].kind = "V" /\ ~ledger[i].on /\ ledger[j].kind = "T"
NeverRefusedWhileVetoed == ~(veto /\ \E c \in Committers : pc[c] = "refused")
==============================================================================
