import Std.Tactic.BVDecide

/-
Reference standalone zero-Mathlib Lean 4 counterexample proof (`bv_decide`) for fixed-width
embedded C menu-index arithmetic: decrementing an unsigned 8-bit selection cursor when the
directory entry count is 0 wraps `0#8 - 1#8` to `255#8`, indexing past a 128-slot entry array.
-/

structure CursorInput where
  entryCount : BitVec 8
  selected   : BitVec 8

abbrev Input := CursorInput

abbrev model (x : Input) : BitVec 8 :=
  if x.selected == 0#8 then x.entryCount - 1#8 else x.selected - 1#8

abbrev satisfies_preconditions (x : Input) : Prop :=
  x.entryCount ≤ 128#8 ∧ x.selected ≤ x.entryCount

abbrev violates_safety_spec (nextIdx : BitVec 8) : Prop :=
  nextIdx ≥ 128#8

theorem counterexample :
    ∃ input : Input, satisfies_preconditions input ∧ violates_safety_spec (model input) :=
  ⟨⟨0#8, 0#8⟩, by bv_decide⟩
