/-!
# 2 台で別々に変えても、入力した値は消えない

欄 1 つを、今の値と、これまでに入力された値の集まりで表す。まとめるときは、時刻の新しいほうを
今の値にし、集まりは両方を合わせる。以前の値として見せるのは、集まりのうち今の値でないもの。

実装（`crates/vault-core/src/merge.rs`）は、以前の値を欄ごとに 20 個（メモは 5 個）までに限る。
ここで証明するのは、その上限に達するまでの性質。
-/
namespace NoHack.Merge

structure Entry where
  time : Nat
  value : Nat
  deriving DecidableEq

/-- 時刻、同じなら値の順。実装と同じ辞書順。 -/
def le (a b : Entry) : Prop := a.time < b.time ∨ (a.time = b.time ∧ a.value ≤ b.value)

instance (a b : Entry) : Decidable (le a b) := by unfold le; infer_instance

theorem total (a b : Entry) : le a b ∨ le b a := by unfold le; omega
theorem trans {a b c : Entry} (h : le a b) (k : le b c) : le a c := by unfold le at *; omega
theorem antisymm {a b : Entry} (h : le a b) (k : le b a) : a = b := by
  cases a; cases b; simp only [le, Entry.mk.injEq] at *; omega

def newer (a b : Entry) : Entry := if le a b then b else a

theorem newer_comm (a b : Entry) : newer a b = newer b a := by
  unfold newer
  split <;> split
  · exact antisymm ‹_› ‹_› |>.symm
  · rfl
  · rfl
  · rcases total a b with h | h <;> contradiction

theorem newer_assoc (a b c : Entry) : newer (newer a b) c = newer a (newer b c) := by
  unfold newer
  by_cases ab : le a b <;> by_cases bc : le b c <;> simp only [ab, bc, ite_true, ite_false]
  · simp only [trans ab bc, ite_true]
  · have cb := (total b c).resolve_left bc
    have ba := (total a b).resolve_left ab
    split
    · exact absurd (trans ‹le a c› cb) ab
    · rfl

structure Field where
  current : Entry
  entered : Entry → Prop

def merge (a b : Field) : Field :=
  ⟨newer a.current b.current, fun e => a.entered e ∨ b.entered e⟩

/-- 利用者が新しい値を入れる。 -/
def edit (a : Field) (e : Entry) : Field := ⟨e, fun x => x = e ∨ a.entered x⟩

/-- 画面の「以前の値」。 -/
def past (a : Field) (e : Entry) : Prop := a.entered e ∧ e ≠ a.current

/-- どちらかの端末で入力した値は、まとめたあとも、今の値か以前の値として残る。 -/
theorem nothing_lost (a b : Field) (e : Entry) (h : a.entered e ∨ b.entered e) :
    e = (merge a b).current ∨ past (merge a b) e := by
  by_cases k : e = (merge a b).current
  · exact Or.inl k
  · exact Or.inr ⟨h, k⟩

/-- 上書きした値も、以前の値として残る。 -/
theorem edit_keeps (a : Field) (e x : Entry) (h : a.entered x) :
    x = (edit a e).current ∨ past (edit a e) x := by
  by_cases k : x = e
  · exact Or.inl k
  · exact Or.inr ⟨Or.inr h, k⟩

/-- 今の値になるのは、両方のうち新しいほう。編集の回数は関係しない。 -/
theorem current_is_newest (a b : Field) :
    le a.current (merge a b).current ∧ le b.current (merge a b).current := by
  simp only [merge, newer]
  split
  · exact ⟨‹_›, (total _ _).elim id id⟩
  · exact ⟨(total _ _).elim id id, (total _ _).resolve_left ‹_›⟩

theorem comm (a b : Field) : merge a b = merge b a := by
  simp only [merge, Field.mk.injEq]
  exact ⟨newer_comm _ _, funext fun _ => propext Or.comm⟩

theorem assoc (a b c : Field) : merge (merge a b) c = merge a (merge b c) := by
  simp only [merge, Field.mk.injEq]
  exact ⟨newer_assoc _ _ _, funext fun _ => propext or_assoc⟩

theorem idem (a : Field) : merge a a = a := by
  cases a
  simp [merge, newer]

end NoHack.Merge
