# Lean 4 Kernel Speedup & Certificate Patterns

> **Who this guide is for:** You do **not** need to read this to run a fleet! This is a technical recipe book that your AI solver agents (and advanced Lean 4 proof authors) consult when a proof is mathematically right but runs too slowly or hits memory/heartbeat limits inside Lean 4's strict kernel checker.

A collection of **14 battle-tested Lean 4 proof engineering patterns** proven live on `lefttosolve.com` under strict kernel verification (**zero `native_decide`, zero custom axioms, `<= 512 KiB` file cap**).

---

## General Kernel Hygiene (Patterns 1–4)

### 1. Split `OMA.solution` Into Standalone Helper Lemmas
Large monolithic proof terms frequently trigger `isDefEq` heartbeats timeouts when unified against the target signature. Isolate computational subgoals, algebraic identities, and case splits into small standalone lemmas and compose them cleanly inside `OMA.solution`.

### 2. Factor Repeated Subexpressions Into Top-Level `def`s
Inside kernel-evaluated terms, local `let` bindings are substituted repeatedly under call-by-name reduction, causing exponential term blowup. Hoist reusable constants, lookup tables, and step functions to top-level `def`s (or `private def`s).

### 3. Raw `Nat` Primitives Over Typeclass Arithmetic in Checkers
Inside computable boolean checkers evaluated by `decide +kernel`, prefer raw `Nat.add`, `Nat.sub`, `Nat.mul`, `Nat.div`, `Nat.mod`, `Nat.ble`, and `Nat.blt` rather than polymorphic `Ring`/`LinearOrder` typeclass instances, avoiding huge dictionary terms in the kernel reducer.

### 4. Eliminate Branching `max` Inside Recursive Accumulators
Standard `max a b` (`if a ≤ b then b else a`) duplicates the recursive call on `a` under Lean's call-by-name kernel reduction, turning linear loops into $O(2^n)$ blowups. Use the branch-free arithmetic identity `b + (a - b)` (for `Nat`) whenever computing running maxima inside recursive kernel functions.

---

## Native C/GMP Kernel Acceleration (Patterns 5–9)

### 5. `Nat.div` / `Nat.mod` by $2^k$ Instead of Bitwise Shifts/Masks (`30–50×` Speedup)
**Never** use `>>>` (`Nat.shiftRight`), `<<<` (`Nat.shiftLeft`), or `&&&` (`Nat.land`) inside kernel-evaluated `Nat` checkers. In Lean 4's kernel, `Nat.div` (`/`) and `Nat.mod` (`%`) dispatch directly to native C/GMP `mpz_fdiv_q` / `mpz_fdiv_r`, whereas bitwise operations reduce structurally in Lean. Replacing bitwise masks/shifts with `/ (2 ^ k)` and `% (2 ^ k)` regularly cuts 80+ second table checks down to ~2 seconds.

### 6. Precomputed GMP Modular-Inverse Coprimality Witnesses
Instead of calling recursive Euclidean `Nat.gcd a p == 1` thousands of times inside the kernel, pass a precomputed inverse witness `inv` and check `a * inv % p == 1` (bridged to Mathlib via `Nat.coprime_of_mul_modEq_one`). Each check reduces in $O(1)$ native GMP multiply + modulo.

### 7. Kronecker Bit-Packing (SIMD-in-GMP) for Vector/DP/Polynomial Checks
Pack an entire $M$-element integer vector into one giant `Nat` with fixed $B$-bit lanes using an $O(M \log M)$ binary-tree packer (`lo + hi * 2 ^ (k * B)`). Bulk vector additions, lane shifts (`* 2 ^ B` / `/ 2 ^ B`), and truncated polynomial multiplications execute in single native C-speed GMP kernel calls (`Nat.add`, `Nat.sub`, `Nat.mul`, `Nat.div`, `Nat.mod`) — turning multi-minute list-based DP checks into `< 15s` proofs.

### 8. Single-GMP Primorial Primality + Packed Witness Tables + Balanced Binary Trees
For finite sweeps of `10k–50k` primality or composite checks:
- Precompute the primorial $P_B = \prod_{p \le B} p$. Any $B < m < \text{next\_prime}(B)^2$ with `Nat.gcd m P_B = 1` is certified prime in **one** GMP call.
- Pack witness tables into base-$B$ `Nat` blocks (e.g., 16 entries per `Nat`) and discharge case splits with balanced binary-tree `B_k` combinators instead of linear `Fin` recursion (avoids `maxRecDepth` and proves 25k+ cases in `< 45s`).

### 9. High-Degree Polynomial / Power-Series / ODE Congruences mod Fermat Primes
For degree $10^3\text{–}10^4$ polynomial or formal power-series identities modulo $p$ (especially Fermat primes $p = 2^w + 1$):
- Use Kronecker-GMP packed `Nat` multiplication (`4w`-bit limbs -> one `Nat.mul` + `Nat.mod` per product),
- Perform SWAR lane-wise parallel folding exploiting $2^w \equiv -1 \pmod p$, and
- Compute factorials / rising products via depth-$d$ balanced binary product trees (`prodPow2`).
Proven to certify degree-12,288 ODE identities mod `65537` in ~35s inside the kernel.

---

## Deep State Machines, Primality, Graphs & Automata (Patterns 10–14)

### 10. `forceNat` Strict WHNF Forcing + Binary Kleisli Iteration + Zero-Inversion ECPP
For deep iterative kernel state machines and 100+-digit primality certificates:
- **Prevent lazy-thunk blowup:** Force intermediate `Nat` accumulators to WHNF with `def forceNat (n : Nat) (f : Nat -> α) : α := match n with | 0 => f 0 | m + 1 => f (m + 1)`.
- **Logarithmic induction:** Compose `Option α` steppers via depth-$k$ binary Kleisli squaring (`comp2`, `comp4`, ..., `comp512`) so 512-step invariant preservation requires only 9 `comp2_rel` lemmas instead of $O(N)$ induction.
- **Zero-Inversion Jacobian ECPP:** Track a single accumulated denominator product `dProd` initialized to the curve discriminant $4A^3 + 27B^2 \pmod p$ across Jacobian doubling/addition (`ecDblJac`/`ecAddJac`), checking **one** final modular inverse witness `dOut * invProd % p == 1` and bridging directly to Mathlib's `WeierstrassCurve.Affine (ZMod ℓ)`. Certifies 130+ digit primes inside the kernel.

### 11. Hopcroft-Compressed Bitmask Automata + Exact Integer Perron Certificates
For self-avoiding-walk, transfer-matrix, or combinatorial growth-constant upper bounds:
- Minimize the transfer automaton offline (Hopcroft minimization to `~10k` states),
- Encode transitions as 4-bit GMP lookup tables,
- Certify the spectral radius upper bound with an explicit exact integer Perron eigenvector inequality $A v \le \lambda v$ checked in the kernel, and finish via Fekete's subadditive lemma.

### 12. Symmetry-Orbit Column-Generation Exact Rational SOS/LP Certificates
For symmetric homogeneous or quadratic inequalities over graphs, configurations, or polytopes:
- Quotient the problem offline by its automorphism group to collapse variables/constraints onto symmetry orbits,
- Run column-generation LP / SOS optimization offline to extract a compact sparse exact rational certificate (often `< 50` orbit terms), and
- Verify the algebraic SOS identity directly in Lean with `ring` / `positivity` / exact rational arithmetic.

### 13. Branchless 9-Op Morton Bit-Spreading for `GF(2)[x]` Squaring & Rabin Irreducibility
For binary polynomial arithmetic and irreducibility proofs in $\mathbb{F}_2[x]$:
- Implement $O(1)$ Frobenius squaring $f(x) \mapsto f(x^2)$ via 9-step Morton bit-interleaving written purely with `Nat.div`/`Nat.mod` power-of-2 splits (Pattern 5 — never bitwise shifts!), paired with Rabin's irreducibility test.

### 14. Fixed-Lane SWAR Bignum Steppers for Cellular Automata & Difference Triangles
When a `10^6+`-cell 2D cellular automaton, iterated absolute-difference triangle, or grid simulation OOMs Lean's kernel under `List Nat` representation:
- Pack an entire row into a single `Nat` with fixed bit-lanes (e.g., 15-bit lanes with guard bit to prevent borrow propagation), and
- Execute each entire row transition in $O(1)$ native GMP `Nat` operations — collapsing millions of list allocations into a few thousand C/GMP calls (`< 25s`, zero `set_option`).

---

## Fast Tactic Profiling Checklist
- Expose slow lines immediately: `lts-fleet compile --worker <x> --max-heartbeats 60000 --file ...`
- Avoid broad `split_ifs at *` or `simp_all` in large proof contexts — target exact hypotheses (`split_ifs at h ⊢`).
- Prefer targeted Mathlib imports over monolithic `import Mathlib` to cut compile overhead from ~45s to ~10–15s.
- Always stay strictly under `512 KiB` per file and verify legal `set_option` forms (`maxHeartbeats`, `maxRecDepth`, `synthInstance.*` with numeric value + `in`).
