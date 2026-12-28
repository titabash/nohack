/-!
# 外した端末は、外した後の鍵を受け取らない

`crates/sync-engine/src/group.rs` の名簿と鍵の世代を写したモデル。鍵は世代ごとに新しく作り、
前の鍵からは導けない（`Vault::rekey`）。
-/
namespace NoHack.Group

structure State where
  epoch : Nat
  members : Nat → Prop
  /-- 端末 `d` が、世代 `e` の鍵を受け取った。 -/
  holds : Nat → Nat → Prop

inductive Step : State → State → Prop where
  | add {s} (d : Nat) :
      Step s ⟨s.epoch, fun x => s.members x ∨ x = d, fun x e => s.holds x e ∨ (x = d ∧ e = s.epoch)⟩
  | renew {s} (gone : Nat → Prop) :
      Step s ⟨s.epoch + 1, fun x => s.members x ∧ ¬ gone x,
        fun x e => s.holds x e ∨ (e = s.epoch + 1 ∧ s.members x ∧ ¬ gone x)⟩

inductive Steps : State → State → Prop where
  | refl {s} : Steps s s
  | tail {a b c} : Steps a b → Step b c → Steps a c

/-- 鍵を持つのは、作られた世代の分だけ。 -/
def Sound (s : State) : Prop := ∀ d e, s.holds d e → e ≤ s.epoch

theorem sound_step {a b : State} (h : Sound a) (st : Step a b) : Sound b := by
  cases st with
  | add d =>
    rintro x e (k | ⟨_, rfl⟩)
    · exact h x e k
    · exact Nat.le_refl _
  | renew g =>
    rintro x e (k | ⟨rfl, _⟩)
    · exact Nat.le_succ_of_le (h x e k)
    · exact Nat.le_refl _

/-- 世代は戻らない。 -/
theorem epoch_never_goes_back {a b : State} (st : Steps a b) : a.epoch ≤ b.epoch := by
  induction st with
  | refl => exact Nat.le_refl _
  | tail _ last ih => cases last with
    | add => exact ih
    | renew => exact Nat.le_succ_of_le ih

/-- 外した直後、外した端末は新しい世代の鍵を持っていない。 -/
theorem removed_device_lacks_new_key {s : State} (sound : Sound s) (gone : Nat → Prop) (d : Nat)
    (hd : gone d) :
    ¬ (s.holds d (s.epoch + 1) ∨ (s.epoch + 1 = s.epoch + 1 ∧ s.members d ∧ ¬ gone d)) := by
  rintro (k | ⟨_, _, n⟩)
  · exact absurd (sound _ _ k) (by omega)
  · exact n hd

/-- 足し直されない限り、名簿にいない端末が新しい鍵を得ることはない。 -/
theorem outsider_gains_nothing {a b : State} (st : Step a b) (d : Nat)
    (out : ¬ a.members d) (notAdded : ¬ b.members d) (e : Nat) (k : b.holds d e) : a.holds d e := by
  cases st with
  | add x =>
    rcases k with k | ⟨same, _⟩
    · exact k
    · exact absurd (Or.inr same) notAdded
  | renew g =>
    rcases k with k | ⟨_, m, _⟩
    · exact k
    · exact absurd m out

end NoHack.Group
