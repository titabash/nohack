/-!
# 決まりどおりに動くクラウドが、計算結果を返す条件

`services/custody` の復旧の要求の扱いを写したモデル。`Vectors.lean` がこのモデルを動かして手順の列を
作り、Rust の側が同じ答えになることをテストで照合する。
-/
namespace NoHack.Custody

def wait : Nat := 72 * 60 * 60
def window : Nat := 7 * 24 * 60 * 60
def maxPending : Nat := 3

structure Request where
  id : Nat
  key : Nat
  requestedAt : Nat
  cancelled : Bool
  deriving Repr, DecidableEq

structure State where
  now : Nat := 0
  next : Nat := 0
  requests : List Request := []
  deriving Repr

inductive Action where
  | tick (seconds : Nat)
  | request (key : Nat)        -- パスキーで本人確認した画面からの要求
  | requestWithoutPasskey (key : Nat)
  | cancel (id : Nat)
  | collect (id key : Nat)
  deriving Repr

inductive Answer where
  | done | opened (id : Nat) | refused | tooMany | notFound | waiting | closed | released
  deriving Repr, DecidableEq

def Request.live (now : Nat) (r : Request) : Bool :=
  !r.cancelled && decide (now < r.requestedAt + wait + window)

def collect (s : State) (id key : Nat) : Answer :=
  match s.requests.find? (fun r => r.id == id && r.key == key) with
  | none => .refused
  | some r =>
    if r.live s.now then
      if s.now < r.requestedAt + wait then .waiting else .released
    else .closed

def step (s : State) : Action → State × Answer
  | .tick n => ({ s with now := s.now + n }, .done)
  | .requestWithoutPasskey _ => (s, .refused)
  | .request key =>
    if maxPending ≤ (s.requests.filter (·.live s.now)).length then (s, .tooMany)
    else ({ s with next := s.next + 1, requests := s.requests ++ [⟨s.next, key, s.now, false⟩] },
          .opened s.next)
  | .cancel id =>
    if s.requests.any (·.id == id) then
      ({ s with requests := s.requests.map fun r => if r.id == id then { r with cancelled := true } else r },
       .done)
    else (s, .notFound)
  | .collect id key => (s, collect s id key)

/-- 計算結果を返すのは、同じ鍵で要求され、72 時間が過ぎ、取り消されていないときだけ。 -/
theorem released_only_when_allowed {s : State} {id key : Nat}
    (h : (step s (.collect id key)).2 = .released) :
    ∃ r ∈ s.requests, r.id = id ∧ r.key = key ∧ r.cancelled = false ∧ r.requestedAt + wait ≤ s.now := by
  simp only [step, collect] at h
  split at h
  · cases h
  · rename_i r found
    have hr := List.find?_some found
    simp only [Bool.and_eq_true, beq_iff_eq] at hr
    refine ⟨r, List.mem_of_find?_eq_some found, hr.1, hr.2, ?_, ?_⟩
    · split at h
      · rename_i live
        simp only [Request.live, Bool.and_eq_true, Bool.not_eq_true'] at live
        exact live.1
      · cases h
    · split at h
      · split at h
        · cases h
        · omega
      · cases h

/-- 要求が加わるのは、パスキーで本人確認した画面からだけ。 -/
theorem requests_need_a_passkey {s : State} {a : Action} {r : Request}
    (new : r ∈ (step s a).1.requests) (old : ∀ q ∈ s.requests, q.id ≠ r.id) :
    ∃ key, a = .request key := by
  cases a with
  | request key => exact ⟨key, rfl⟩
  | tick n => exact absurd rfl (old r new)
  | requestWithoutPasskey k => exact absurd rfl (old r new)
  | collect i k => exact absurd rfl (old r new)
  | cancel i =>
    simp only [step] at new
    split at new
    · simp only [List.mem_map] at new
      obtain ⟨q, hq, e⟩ := new
      have := old q hq
      split at e <;> subst e <;> exact absurd rfl this
    · exact absurd rfl (old r new)

/-- `id` の要求は全て取り消されていて、番号は使い回されない。 -/
def Dead (id : Nat) (s : State) : Prop :=
  id < s.next ∧ ∀ r ∈ s.requests, r.id = id → r.cancelled = true

theorem dead_stays_dead {id : Nat} {s : State} (h : Dead id s) (a : Action) :
    Dead id (step s a).1 := by
  obtain ⟨lt, dead⟩ := h
  cases a with
  | tick n => exact ⟨lt, dead⟩
  | requestWithoutPasskey k => exact ⟨lt, dead⟩
  | collect i k => exact ⟨lt, dead⟩
  | request key =>
    simp only [step]
    split
    · exact ⟨lt, dead⟩
    · refine ⟨Nat.lt_succ_of_lt lt, fun r hr e => ?_⟩
      simp only [List.mem_append, List.mem_singleton] at hr
      rcases hr with hr | rfl
      · exact dead r hr e
      · simp only at e; omega
  | cancel i =>
    simp only [step]
    split
    · refine ⟨lt, fun r hr e => ?_⟩
      simp only [List.mem_map] at hr
      obtain ⟨q, hq, rfl⟩ := hr
      split at e
      · rename_i c; simp [c]
      · rename_i c; simp only [c]; exact dead q hq e
    · exact ⟨lt, dead⟩

def run (s : State) : List Action → State
  | [] => s
  | a :: rest => run (step s a).1 rest

/-- 取り消した要求には、そのあと何をしても、計算結果を返さない。 -/
theorem cancelled_is_never_released {id key : Nat} {s : State} (h : Dead id s)
    (later : List Action) : (step (run s later) (.collect id key)).2 ≠ .released := by
  have dead : Dead id (run s later) := by
    induction later generalizing s with
    | nil => exact h
    | cons a rest ih => exact ih (dead_stays_dead h a)
  intro released
  obtain ⟨r, hr, e, _, alive, _⟩ := released_only_when_allowed released
  rw [dead.2 r hr e] at alive
  cases alive

end NoHack.Custody
