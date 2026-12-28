/-!
# 同期すると、どの順で取り込んでも同じ行に落ち着く

項目の順位は（版、中身があるか、更新時刻、暗号文のハッシュ）の辞書順。大きいほうを残す。
-/
namespace NoHack.Rank

structure Row where
  version : Nat
  live : Nat       -- 中身があれば 1、削除の印なら 0
  updatedAt : Nat
  digest : Nat
  deriving Repr, DecidableEq

def le (a b : Row) : Prop :=
  a.version < b.version ∨ (a.version = b.version ∧ (a.live < b.live ∨ (a.live = b.live ∧
    (a.updatedAt < b.updatedAt ∨ (a.updatedAt = b.updatedAt ∧ a.digest ≤ b.digest)))))

instance (a b : Row) : Decidable (le a b) := by unfold le; infer_instance

theorem total (a b : Row) : le a b ∨ le b a := by unfold le; omega
theorem trans {a b c : Row} (h : le a b) (k : le b c) : le a c := by unfold le at *; omega
theorem antisymm {a b : Row} (h : le a b) (k : le b a) : a = b := by
  cases a; cases b; simp only [le, Row.mk.injEq] at *; omega

def keep (a b : Row) : Row := if le a b then b else a

theorem comm (a b : Row) : keep a b = keep b a := by
  unfold keep
  split <;> split
  · exact antisymm ‹_› ‹_› |>.symm
  · rfl
  · rfl
  · rcases total a b with h | h <;> contradiction

theorem idem (a : Row) : keep a a = a := by unfold keep; split <;> rfl

theorem assoc (a b c : Row) : keep (keep a b) c = keep a (keep b c) := by
  unfold keep
  by_cases ab : le a b <;> by_cases bc : le b c <;> simp only [ab, bc, ite_true, ite_false]
  · simp only [trans ab bc, ite_true]
  · have cb := (total b c).resolve_left bc
    have ba := (total a b).resolve_left ab
    split
    · exact absurd (trans ‹le a c› cb) ab
    · rfl

end NoHack.Rank
