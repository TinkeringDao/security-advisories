/-
Reference standalone zero-Mathlib Lean 4 counterexample proof (`omega`) for a protocol
tally-verifier invariant gap: a verifier checking only per-ballot-box non-negativity and
upper bound `boxCount ≤ maxPerBox` without checking the cross-box election ceiling permits
aggregate tally states exceeding `electionMaxVotes`.
-/

structure TallyState where
  boxA : Nat
  boxB : Nat

abbrev Input := TallyState

abbrev maxPerBox : Nat := 100
abbrev electionMaxVotes : Nat := 150

abbrev model (s : Input) : Nat :=
  s.boxA + s.boxB

abbrev satisfies_preconditions (s : Input) : Prop :=
  s.boxA ≤ maxPerBox ∧ s.boxB ≤ maxPerBox

abbrev violates_safety_spec (aggregateVotes : Nat) : Prop :=
  aggregateVotes > electionMaxVotes

theorem counterexample :
    ∃ input : Input, satisfies_preconditions input ∧ violates_safety_spec (model input) := by
  refine ⟨⟨90, 85⟩, ?_⟩
  dsimp [satisfies_preconditions, violates_safety_spec, model, maxPerBox, electionMaxVotes]
  omega
