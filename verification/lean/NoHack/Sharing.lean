/-!
# 断片 1 個は、復旧鍵について何の情報も持たない

2-of-n の秘密分散。秘密 `s` と乱数 `a` から、`x` 番の断片は `s + a * x`。
どの断片の値 `y` に対しても、どの秘密の候補 `s'` にも、ちょうど 1 つの乱数が対応する。
乱数は一様に選ぶので、断片 1 個を見ても、どの候補も同じだけありえる。
-/
namespace NoHack.Sharing

/-- 使う体の性質（Ristretto255 のスカラー体が満たす）。 -/
class Field (F : Type) extends Add F, Mul F, Neg F, Zero F, One F where
  inv : F → F
  add_assoc : ∀ a b c : F, a + b + c = a + (b + c)
  add_comm : ∀ a b : F, a + b = b + a
  add_zero : ∀ a : F, a + 0 = a
  add_neg : ∀ a : F, a + -a = 0
  mul_assoc : ∀ a b c : F, a * b * c = a * (b * c)
  mul_one : ∀ a : F, a * 1 = a
  inv_mul : ∀ a : F, a ≠ 0 → inv a * a = 1
  mul_inv : ∀ a : F, a ≠ 0 → a * inv a = 1

variable {F : Type} [Field F]
open Field

def share (s a x : F) : F := s + a * x

theorem add_left_cancel {a b c : F} (h : a + b = a + c) : b = c := by
  have k : -a + (a + b) = -a + (a + c) := by rw [h]
  rwa [← add_assoc, ← add_assoc, add_comm (-a) a, add_neg, add_comm 0 b, add_comm 0 c,
    add_zero, add_zero] at k

/-- どの秘密の候補にも、見えている断片と辻褄の合う乱数がある。 -/
theorem one_share_fits_every_secret (x y s' : F) (hx : x ≠ 0) :
    ∃ a, share s' a x = y := by
  refine ⟨(-s' + y) * inv x, ?_⟩
  unfold share
  rw [mul_assoc, inv_mul x hx, mul_one, ← add_assoc, add_neg, add_comm, add_zero]

/-- その乱数は 1 つしかない（候補ごとの起こりやすさが等しい）。 -/
theorem the_fit_is_unique (x s' a b : F) (hx : x ≠ 0) (h : share s' a x = share s' b x) :
    a = b := by
  have k : a * x * inv x = b * x * inv x := by rw [add_left_cancel h]
  rwa [mul_assoc, mul_assoc, mul_inv x hx, mul_one, mul_one] at k

end NoHack.Sharing
