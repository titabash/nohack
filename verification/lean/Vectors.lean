import NoHack

/-! モデルを動かして、Rust と照合する手順の列を作る（`lake exe vectors custody|rank`）。 -/

open NoHack

def lcg (x : Nat) : Nat := (x * 6364136223846793005 + 1442695040888963407) % 2 ^ 64

def pick (x n : Nat) : Nat := (x / 2 ^ 32) % n

def action (x y z : Nat) : Custody.Action :=
  let near := [0, 1, 3600, Custody.wait - 1, Custody.wait, Custody.wait + 1, Custody.window - 1, Custody.window, 86400]
  match pick x 10 with
  | 0 | 1 | 2 => .tick (near[pick y near.length]!)
  | 3 | 4 => .request (pick y 3)
  | 5 => .requestWithoutPasskey (pick y 3)
  | 6 => .cancel (pick y 6)
  | _ => .collect (pick y 6) (pick z 3)

def showAction : Custody.Action → String
  | .tick n => s!"tick {n}"
  | .request k => s!"request {k}"
  | .requestWithoutPasskey k => s!"nopasskey {k}"
  | .cancel i => s!"cancel {i}"
  | .collect i k => s!"collect {i} {k}"

def showAnswer : Custody.Answer → String
  | .done => "done" | .opened i => s!"opened {i}" | .refused => "refused" | .tooMany => "toomany"
  | .notFound => "notfound" | .waiting => "waiting" | .closed => "closed" | .released => "released"

partial def custody (seed : Nat) (left : Nat) (s : Custody.State) : IO Nat := do
  if left == 0 then return seed
  let x := lcg seed; let y := lcg x; let z := lcg y
  let a := action x y z
  let (s', r) := Custody.step s a
  IO.println s!"{showAction a} -> {showAnswer r}"
  custody z (left - 1) s'

def rank (seed : Nat) : IO Nat := do
  let mut x := seed
  let mut out := []
  for m in [3, 2, 3, 3, 3, 2, 3, 3] do
    x := lcg x
    out := out ++ [pick x m]
  match out with
  | [a, b, c, d, e, f, g, h] =>
    let (p, q) := ((⟨a, b, c, d⟩, ⟨e, f, g, h⟩) : Rank.Row × Rank.Row)
    IO.println s!"{a} {b} {c} {d} {e} {f} {g} {h} -> {if decide (Rank.le p q) then 1 else 0}"
  | _ => pure ()
  return x

def main (args : List String) : IO Unit := do
  let mut seed := 20261228
  match args with
  | ["custody"] =>
    for _ in [0:60] do
      IO.println "new"
      seed ← custody seed 60 {}
  | ["rank"] => for _ in [0:500] do seed ← rank seed
  | _ => throw (.userError "usage: vectors custody|rank")
