/-!
# クラウドを乗っ取った者は、Vault の中身を導けない

暗号を「鍵がなければ開かない箱」とみなすモデル（Dolev–Yao）。攻撃者は、クラウドの持ち物を全て持ち、
決まりを無視して、できる計算を何度でも行う。
-/
namespace NoHack.Breach

inductive Term where
  | payload               -- Vault 鍵とバックアップの認証鍵
  | items                 -- 項目の中身
  | outer                 -- 外側の鍵（クラウドに渡さない）
  | share (i : Nat)       -- 復旧断片
  | assist (i : Nat)      -- 断片 1 個分の計算結果
  | locked (t : Term)     -- 外側の鍵で暗号化したもの
  | capsule (t : Term)    -- 復旧公開鍵で暗号化したもの
  | storageKey            -- クラウドの保管用の鍵
  | passkeyPublic
  deriving DecidableEq

open Term

/-- `K` から計算で得られるもの。 -/
inductive Derives (K : Term → Prop) : Term → Prop where
  | known {t} : K t → Derives K t
  | compute {i t} : Derives K (share i) → Derives K (capsule t) → Derives K (assist i)
  | combine {i j t} : i ≠ j → Derives K (assist i) → Derives K (assist j) →
      Derives K (capsule t) → Derives K t
  | unlock {t} : Derives K outer → Derives K (locked t) → Derives K t
  | lock {t} : Derives K outer → Derives K t → Derives K (locked t)
  | wrap {t} : Derives K t → Derives K (capsule t)

/-- クラウドの持ち物の全て。 -/
def cloud : Term → Prop
  | share 2 | storageKey | passkeyPublic => True
  | capsule (locked payload) | locked items => True
  | _ => False

/-- クラウドに加えて、ほかの断片まで全て盗んだ場合の持ち物。 -/
def cloudAndEveryShare (t : Term) : Prop := cloud t ∨ ∃ i, t = share i

/-- 外側の鍵なしでは開けないもの。 -/
def Harmless : Term → Prop
  | payload | items | outer => False
  | capsule t => Harmless t
  | _ => True

theorem stays_harmless {K : Term → Prop} (h : ∀ t, K t → Harmless t) :
    ∀ t, Derives K t → Harmless t := by
  intro t d
  induction d with
  | known k => exact h _ k
  | compute => trivial
  | combine _ _ _ _ _ _ ih => exact ih
  | unlock _ _ ih _ => exact ih.elim
  | lock => trivial
  | wrap _ ih => exact ih

theorem cloud_harmless : ∀ t, cloudAndEveryShare t → Harmless t := by
  rintro t (h | ⟨i, rfl⟩)
  · unfold cloud at h
    split at h <;> first | trivial | exact h.elim
  · trivial

/-- ほかの断片まで全て盗んでも、Vault 鍵も項目も得られない。 -/
theorem breach_reveals_nothing :
    ¬ Derives cloudAndEveryShare payload ∧ ¬ Derives cloudAndEveryShare items :=
  ⟨fun d => stays_harmless cloud_harmless _ d, fun d => stays_harmless cloud_harmless _ d⟩

theorem cloud_alone_reveals_nothing : ¬ Derives cloud payload ∧ ¬ Derives cloud items :=
  ⟨fun d => stays_harmless (fun t h => cloud_harmless t (.inl h)) _ d,
   fun d => stays_harmless (fun t h => cloud_harmless t (.inl h)) _ d⟩

/-- モデルが厳しすぎて何も開けない、ということはない: 正しい持ち主は開ける。 -/
theorem owner_recovers :
    Derives (fun t => cloud t ∨ t = share 1 ∨ t = outer) payload := by
  have c : Derives (fun t => cloud t ∨ t = share 1 ∨ t = outer) (capsule (locked payload)) :=
    .known (.inl trivial)
  exact .unlock (.known (.inr (.inr rfl)))
    (.combine (i := 1) (j := 2) (by decide)
      (.compute (.known (.inr (.inl rfl))) c) (.compute (.known (.inl trivial)) c) c)

end NoHack.Breach
