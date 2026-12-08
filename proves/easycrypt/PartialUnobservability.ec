(* ===================================================================== *)
(*  UPPIT-SSO : partial unobservability core (EasyCrypt)                 *)
(*                                                                       *)
(*  Scope.  This file formalises the DDH-based indistinguishability       *)
(*  backbone of the paper's partial-unobservability proof (main.tex       *)
(*  Lemmas unobs1/unobs2/unobs3). The full protocol is not formalised here;*)
(*  bounded challenge-relevant bookkeeping is in                          *)
(*  PartialUnobservabilityOracle.ec. The full permutation/anonymity-group  *)
(*  simulation remains open; see SPEC.md §5 and DESIGN.md.                *)
(*                                                                       *)
(*  Group model.  We use the standard EasyCrypt clone of DiffieHellman:   *)
(*  a cyclic group of prime order with generator g, exponent type exp,    *)
(*  uniform exponent distribution dt (= FD.dt = dunifin) and the action   *)
(*  (^) : group -> exp -> group satisfying (g^a)^b = g^(a*b).  Group       *)
(*  multiplication is unavailable; all the algebra below is exponent      *)
(*  arithmetic only.                                                     *)
(*                                                                       *)
(*  DEVIATION FROM THE PAPER (documented, not hidden).                    *)
(*  The paper's quantifiers on exponents range over Z_p^* (nonzero).      *)
(*  EasyCrypt's `dt` is uniform on all of Z_p = exp, including 0.  This    *)
(*  is the model fixed by DESIGN.md and DiffieHellman.ec.  All results    *)
(*  below are therefore stated for the full-exponent model.  On the       *)
(*  property-relevant steps this only makes distributions *more* uniform  *)
(*  (sampling 0 has probability 1/order), so no security is gained; the    *)
(*  identity statements are exact, not merely up to 1/order.              *)
(*                                                                       *)
(*  DEVIATION FROM THE PAPER (reduction for unobs2).                      *)
(*  The paper's unobs2 reduction swaps only the 4th/5th components.       *)
(*  Taken with the paper's printed `b*_2 := (b' != b*_UPPIT)` this        *)
(*  computes the *complement* of the intended win predicate, which is     *)
(*  harmless after taking absolute values but obscures the argument.      *)
(*  We formalise the equivalent, sign-clean reduction: on bt it feeds     *)
(*  A(X0,X1,Y,Z,W) for bt=0 and A(X0,X1,Y,W,Z) for bt=1 and returns       *)
(*  (bt <> guess).  This is the reduction whose two branches are          *)
(*  *literally* the two branches of G_order, so the probability identity   *)
(*  is exact.  (A brute-force check over a 5-element toy group confirms    *)
(*  both variants yield 2|Pr[G_two(B(A))]-1/2| = |Pr[G_order(A)]-1/2|.)    *)
(*                                                                       *)
(*  DEVIATION FROM THE PAPER (reduction for unobs3).                      *)
(*  main.tex Lemma unobs3 samples v,w and, depending on b', feeds A       *)
(*  either (g^v,g^x,g^y,g^{vy},g^{z_b}) or (g^x,g^v,g^y,g^{z_b},g^w).    *)
(*  This is formalised verbatim as B3 below.  Its proof uses the          *)
(*  "crossed" hybrid: the two crossed branches (b_orig=0,b'=1) and        *)
(*  (b_orig=1,b'=0) carry the same view distribution with complementary    *)
(*  win predicates, so they cancel; the real branch with b'=0 reproduces   *)
(*  Exp_2's real branch and the random branch with b'=1 reproduces its     *)
(*  random branch.  Hence Pr[G_ddh(B3(A))] = Pr[G_two(A)]/2 + 1/4.        *)
(*                                                                       *)
(*  STATUS (what is actually machine-checked in THIS file).               *)
(*    * unobs1 : fully proved below (distribution-level conditioning       *)
(*      lemma unobs1_prob, arithmetic lemma unobs1_arith, and their         *)
(*      combination unobs1).                                               *)
(*    * unobs2 : the game-simulation equation                              *)
(*          Pr[G_two_p(B2_p(A))] = Pr[G_order_p(A):!res]/2 + 1/4           *)
(*      is now a closed theorem (lemma `unobs2`).  It is proved for the    *)
(*      normal-form copies `G_two_p`, `B2_p`, `G_order_p` appended below;   *)
(*      these are the paper's G_two/B2/G_order with the branch bit and     *)
(*      intermediate view variables named explicitly (a semantics-         *)
(*      preserving normal form).  `G_order_p.main` returns the             *)
(*      complementary bit, so its *winning* event is `!res`, which is the  *)
(*      Pr[G_order] of the paper.  The proof follows the DDH.ec pattern:   *)
(*      `Sample_bool_lossless` plus the two branch probabilities           *)
(*      (lemma `w2_true_half` and `w2_false_not`), and it does NOT use     *)
(*      `LorR.pr_AdvLR_AdvRndLR` (which is broken in this build).          *)
(*    * unobs3 : the equation                                              *)
(*          Pr[G_ddh_q(A)] = Pr[G_two_q(A)]/2 + 1/4                        *)
(*      is now a closed theorem (lemma `unobs3`, for the normal-form copies *)
(*      `G_ddh_q`, `G_two_q` appended below; `G_ddh_q` inlines B3 in the   *)
(*      normal form and `G_two_q` is the normal form of G_two).  The proof  *)
(*      splits on the two fair coins: the diagonal branches give the two    *)
(*      branches of G_two, and the crossed branches both give the same      *)
(*      `Cross` game, so they cancel.  It uses `Sample_bool_lossless` and   *)
(*      the branch identities (lemmas `wt_true`, `wt_false`, `wf_true`,     *)
(*      `wf_false`, `w3t_rand`, `w3f_rand`) and no DDH assumption.          *)
(* ===================================================================== *)

require import AllCore Distr DBool RealSeries.
require (*--*) DiffieHellman.
require import SampleBool.

clone DiffieHellman as DH.
import DH.DDH DH.G DH.GP DH.FD DH.GP.ZModE.
(* Real absolute value lemmas (ger0_norm, normrM, ...). *)
import StdOrder.RealOrder.

(* --------------------------------------------------------------------- *)
(*  Adversary interfaces                                                  *)
(* --------------------------------------------------------------------- *)

module type Adv5 = {
  proc guess(x0 x1 y z w : group) : bool
}.

module type Adv3 = {
  proc guess(x y z : group) : bool
}.

(* --------------------------------------------------------------------- *)
(*  Games                                                                 *)
(* --------------------------------------------------------------------- *)

(* Paper's Exp^DDH_UPPIT: A receives (g^x0,g^x1,g^y,g^{x_b y},g^{x_{1-b}y}). *)
module G_order (A : Adv5) = {
  proc main() : bool = {
    var b, g', x0, x1, y;

    b <$ dbool;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    g' <@ A.guess(g ^ x0, g ^ x1, g ^ y,
                  if b then g ^ (x1 * y) else g ^ (x0 * y),
                  if b then g ^ (x0 * y) else g ^ (x1 * y));
    return (g' = b);
  }
}.

(* Paper's Exp_2: b=0 gives (g^x0,g^x1,g^y,g^{x0 y},g^{x1 y});
   b=1 gives a uniformly random pair in the last two coordinates.       *)
module G_two (A : Adv5) = {
  proc main() : bool = {
    var b, g', x0, x1, y, z, w;

    b <$ dbool;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    if (b) { z <$ dt; w <$ dt; } else { z <- x0 * y; w <- x1 * y; }
    g' <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ w);
    return (g' = b);
  }
}.

(* Standard DDH as a bit-guessing game (real vs random triple).          *)
module G_ddh (A : Adv3) = {
  proc main() : bool = {
    var b, g', x, y, z;

    b <$ dbool;
    x <$ dt; y <$ dt;
    if (b) { z <$ dt; } else { z <- x * y; }
    g' <@ A.guess(g ^ x, g ^ y, g ^ z);
    return (g' = b);
  }
}.

(* The two standard DDH experiments, real (0) and random (1).            *)
module DDH0 (A : Adv3) = {
  proc main() : bool = {
    var x, y, g';
    x <$ dt; y <$ dt;
    g' <@ A.guess(g ^ x, g ^ y, g ^ (x * y));
    return g';
  }
}.

module DDH1 (A : Adv3) = {
  proc main() : bool = {
    var x, y, z, g';
    x <$ dt; y <$ dt; z <$ dt;
    g' <@ A.guess(g ^ x, g ^ y, g ^ z);
    return g';
  }
}.

(* --------------------------------------------------------------------- *)
(*  Reductions                                                            *)
(* --------------------------------------------------------------------- *)

(* unobs2 swap reduction.  Written in the sign-clean equivalent form:
   bt=0 -> no swap, bt=1 -> swap of components 4 and 5; output bt<>guess. *)
module B2 (A : Adv5) : Adv5 = {
  proc guess(X0 X1 Y Z W : group) : bool = {
    var bt, g';

    bt <$ dbool;
    if (bt) { g' <@ A.guess(X0, X1, Y, W, Z); }
    else    { g' <@ A.guess(X0, X1, Y, Z, W); }
    return (bt <> g');
  }
}.

(* unobs3 two-branch hybrid (main.tex Lemma unobs3, verbatim shape).
   Input is the DDH triple (g^x,g^y,g^{z_b}).
   bt=0 -> (g^v, g^x, g^y, g^{v y}, g^{z_b})    (real branch of Exp_2)
   bt=1 -> (g^x, g^v, g^y, g^{z_b}, g^w)         (crossed / random)     *)
module B3 (A : Adv5) : Adv3 = {
  proc guess(X Y Z : group) : bool = {
    var bt, v, w, gp;

    bt <$ dbool; v <$ dt; w <$ dt;
    if (bt) { gp <@ A.guess(X, g ^ v, Y, Z, g ^ w); }
    else    { gp <@ A.guess(g ^ v, X, Y, Y ^ v, Z); }
    return gp;
  }
}.

(* --------------------------------------------------------------------- *)
(*  Elementary distribution facts                                         *)
(* --------------------------------------------------------------------- *)

lemma exp_swap_prod :
  dmap (dt `*` dt) (fun (p : exp * exp) => (p.`2, p.`1)) = dt `*` dt.
proof.
  by rewrite -dprodC.
qed.
(* ===================================================================== *)
(*  unobs1 : the combinatorial / conditioning part                        *)
(*                                                                       *)
(*  The paper conditions on an event E (Pr[E] = p) that is independent    *)
(*  of the hidden DDH bit.  On E the reduction output is distributed as   *)
(*  the inner experiment `Inner`; on NOT E it is a fair coin.  Hence      *)
(*                                                                       *)
(*        Pr[Win] = (1-p)/2 + p * Pr[Inner]                              *)
(*                                                                       *)
(*  and therefore |Pr[Win]-1/2| = p*|Pr[Inner]-1/2|.                     *)
(*                                                                       *)
(*  The conditioning arithmetic is formalised at the distribution level. *)
(*  Finite guessing lemmas below also prove the adaptive hit probability  *)
(*  when the full transcript distribution is independent of the hidden   *)
(*  target. The concrete stateful oracles have not been shown to satisfy  *)
(*  that conditional-view premise; see RESULTS_unobs.md.                  *)
(* ===================================================================== *)

import DBool.Biased.

lemma mu1_dbiased_true (p : real) :
  0%r <= p <= 1%r => mu1 (dbiased p) true = p.
proof.
  move=> hp; by rewrite dbiased1E clamp_id.
qed.

lemma mu1_dbiased_false (p : real) :
  0%r <= p <= 1%r => mu1 (dbiased p) false = 1%r - p.
proof.
  move=> hp; by rewrite dbiased1E clamp_id.
qed.

lemma dbool_mu1_true : mu1 dbool true = 1%r/2%r.
proof. by rewrite dbool1E. qed.

(* The generic conditioning lemma. *)
lemma unobs1_prob (D : bool distr) (p : real) :
  0%r <= p <= 1%r =>
  is_lossless D =>
  mu (dlet (dbiased p) (fun e => if e then D else dbool)) (pred1 true)
  = p * mu D (pred1 true) + (1%r - p) * (1%r/2%r).
proof.
  move=> hp hD.
  rewrite dletE_bool !mu1_dbiased_true // !mu1_dbiased_false //.
  rewrite /=.
  rewrite dbool1E.
  by ring.
qed.

(* The absolute-value form, pure arithmetic. *)
lemma unobs1_arith (p inner win : real) :
  0%r <= p <= 1%r =>
  win = p * inner + (1%r - p) * (1%r/2%r) =>
  `|win - 1%r/2%r| = p * `|inner - 1%r/2%r|.
proof.
  move=> [hp0 hp1] hw.
  have h : win - 1%r/2%r = p * (inner - 1%r/2%r) by rewrite hw; ring.
  rewrite h normrM.
  have hpp : `|p| = p by apply ger0_norm.
  by rewrite hpp.
qed.

(* Combined statement mirroring the paper's use of unobs1. *)
lemma unobs1 (D : bool distr) (p : real) :
  0%r <= p <= 1%r =>
  is_lossless D =>
  `|mu (dlet (dbiased p) (fun e => if e then D else dbool)) (pred1 true)
     - 1%r/2%r|
  = p * `|mu D (pred1 true) - 1%r/2%r|.
proof.
  move=> hp hD.
  apply unobs1_arith => //.
  exact (unobs1_prob D p hp hD).
qed.

(* ===================================================================== *)
(*  The combinatorial step shared by unobs2 and unobs3                    *)
(*                                                                       *)
(*  Both reductions of the paper establish a probability equation        *)
(*      Pr[Reduction] = (1/2) * Pr[Inner] + 1/4 .                         *)
(*  The lemma below is the exact arithmetic consequence: the factor 2.    *)
(* ===================================================================== *)

lemma factor2_arith (inner red : real) :
  red = (1%r/2%r) * inner + 1%r/4%r =>
  `|inner - 1%r/2%r| = 2%r * `|red - 1%r/2%r|.
proof.
  move=> ->.
  have h : (1%r/2%r) * inner + 1%r/4%r - 1%r/2%r
         = (inner - 1%r/2%r) * (1%r/2%r) by field => //; smt.
  rewrite h normrM.
  have hh : `|1%r/2%r| = 1%r/2%r by apply ger0_norm; apply divr_ge0.
  rewrite hh.
  have e : 2%r * (`|inner - 1%r/2%r| * (1%r/2%r)) = `|inner - 1%r/2%r|
    by field => //; smt.
  by rewrite e.
qed.

(* unobs2, reduction-correctness step isolated as an explicit hypothesis for
   the ORIGINAL modules: the bridge from G_two(B2(A)) to the normal form
   G_two_p(B2_p(A)) is not mechanised, only argued in RESULTS_unobs.md.
   The normal-form equation itself is proved directly by lemma unobs2 below. *)
lemma unobs2_from_equation (A <: Adv5) &m :
  Pr[G_two(B2(A)).main() @ &m : res]
  = (1%r/2%r) * Pr[G_order(A).main() @ &m : res] + 1%r/4%r =>
  `|Pr[G_order(A).main() @ &m : res] - 1%r/2%r|
  = 2%r * `|Pr[G_two(B2(A)).main() @ &m : res] - 1%r/2%r|.
proof.
  move=> h.
  exact (factor2_arith (Pr[G_order(A).main() @ &m : res])
                       (Pr[G_two(B2(A)).main() @ &m : res]) h).
qed.

(* unobs3, same shape: Pr[G_ddh(B3(A))] = Pr[G_two(A)]/2 + 1/4. *)
lemma unobs3_from_equation (A <: Adv5) &m :
  Pr[G_ddh(B3(A)).main() @ &m : res]
  = (1%r/2%r) * Pr[G_two(A).main() @ &m : res] + 1%r/4%r =>
  `|Pr[G_two(A).main() @ &m : res] - 1%r/2%r|
  = 2%r * `|Pr[G_ddh(B3(A)).main() @ &m : res] - 1%r/2%r|.
proof.
  move=> h.
  exact (factor2_arith (Pr[G_two(A).main() @ &m : res])
                       (Pr[G_ddh(B3(A)).main() @ &m : res]) h).
qed.


(* ===================================================================== *)
(*  MECHANISED unobs2 (equation proved; normal-form games)               *)
(* ===================================================================== *)

module G_two_p (A : Adv5) = {
  proc main() : bool = {
    var x, r, x0, x1, y, z, w;
    x <$ dbool;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    if (x) { z <$ dt; w <$ dt; } else { z <- x0 * y; w <- x1 * y; }
    r <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ w);
    return (x = r);
  }
}.

module B2_p (A : Adv5) : Adv5 = {
  proc guess(vx0 vx1 vy vz vw : group) : bool = {
    var bt, gA;
    bt <$ dbool;
    if (bt) { gA <@ A.guess(vx0, vx1, vy, vw, vz); }
    else    { gA <@ A.guess(vx0, vx1, vy, vz, vw); }
    return (bt <> gA);
  }
}.

module G_two_p_v (A : Adv5) = {
  proc main() : bool = {
    var x, bb, r, x0, x1, y, z, w;
    x <$ dbool;
    bb <- x;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    if (bb) { z <$ dt; w <$ dt; } else { z <- x0 * y; w <- x1 * y; }
    r <@ B2_p(A).guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ w);
    return (x = r);
  }
}.

module W2 (A : Adv5) = {
  proc work(bb : bool) : bool = {
    var bt, x0, x1, y, z, w, gA, vx0, vx1, vy, vz, vw;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    if (bb) { z <$ dt; w <$ dt; } else { z <- x0 * y; w <- x1 * y; }
    vx0 <- g ^ x0; vx1 <- g ^ x1; vy <- g ^ y; vz <- g ^ z; vw <- g ^ w;
    bt <$ dbool;
    if (bt) { gA <@ A.guess(vx0, vx1, vy, vw, vz); }
    else    { gA <@ A.guess(vx0, vx1, vy, vz, vw); }
    return (bt <> gA);
  }
}.

lemma g_two_eq_v (A <: Adv5) &m :
  Pr[G_two_p(B2_p(A)).main() @ &m : res] = Pr[G_two_p_v(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
inline{1} B2_p(A).guess.
inline{2} B2_p(A).guess.
sim.
qed.

lemma g_two_v_eq_rand (A <: Adv5) &m :
  Pr[G_two_p_v(A).main() @ &m : res] =
  Pr[MB.M.Rand(W2(A)).main() @ &m : res.`1 = res.`2].
proof.
byequiv (_: ={glob A} ==> res{1} = (res{2}.`1 = res{2}.`2)) => //.
proc.
inline{1} B2_p(A).guess.
inline{2} MB.M.Rand(W2(A)).main W2(A).work.
wp.
simplify.
sim.
qed.

(* ============  additional games for the two branch probabilities ============ *)

module G_order_p (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z, w, bt, gA, vx0, vx1, vy, vz, vw;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z <- x0 * y; w <- x1 * y;
    vx0 <- g ^ x0; vx1 <- g ^ x1; vy <- g ^ y; vz <- g ^ z; vw <- g ^ w;
    bt <$ dbool;
    if (bt) { gA <@ A.guess(vx0, vx1, vy, vw, vz); }
    else    { gA <@ A.guess(vx0, vx1, vy, vz, vw); }
    return (bt <> gA);
  }
}.

module B0 (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z, w, gA, vx0, vx1, vy, vz, vw;
    x0 <$ dt; x1 <$ dt; y <$ dt; z <$ dt; w <$ dt;
    vx0 <- g ^ x0; vx1 <- g ^ x1; vy <- g ^ y; vz <- g ^ z; vw <- g ^ w;
    gA <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ w);
    return gA;
  }
}.

module B1 (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z, w, gA, vx0, vx1, vy, vz, vw;
    x0 <$ dt; x1 <$ dt; y <$ dt; z <$ dt; w <$ dt;
    vx0 <- g ^ x0; vx1 <- g ^ x1; vy <- g ^ y; vz <- g ^ z; vw <- g ^ w;
    gA <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ w, g ^ z);
    return gA;
  }
}.

module A0 (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z, w, gA, vx0, vx1, vy, vz, vw;
    x0 <$ dt; x1 <$ dt; y <$ dt; z <$ dt; w <$ dt;
    vx0 <- g ^ x0; vx1 <- g ^ x1; vy <- g ^ y; vz <- g ^ z; vw <- g ^ w;
    gA <@ A.guess(vx0, vx1, vy, vz, vw);
    return gA;
  }
}.

module A1 (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z, w, gA, vx0, vx1, vy, vz, vw;
    x0 <$ dt; x1 <$ dt; y <$ dt; z <$ dt; w <$ dt;
    vx0 <- g ^ x0; vx1 <- g ^ x1; vy <- g ^ y; vz <- g ^ z; vw <- g ^ w;
    gA <@ A.guess(vx0, vx1, vy, vw, vz);
    return gA;
  }
}.

module Wb (A : Adv5) = {
  proc work(bt : bool) : bool = {
    var x0, x1, y, z, w, gA, vx0, vx1, vy, vz, vw;
    x0 <$ dt; x1 <$ dt; y <$ dt; z <$ dt; w <$ dt;
    vx0 <- g ^ x0; vx1 <- g ^ x1; vy <- g ^ y; vz <- g ^ z; vw <- g ^ w;
    if (bt) { gA <@ A.guess(vx0, vx1, vy, vw, vz); }
    else    { gA <@ A.guess(vx0, vx1, vy, vz, vw); }
    return (bt <> gA);
  }
}.

lemma swap_view (A <: Adv5) &m :
  Pr[B0(A).main() @ &m : res] = Pr[B1(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
swap{2} 4 1.
sim.
qed.

lemma a0_b0 (A <: Adv5) &m :
  Pr[A0(A).main() @ &m : res] = Pr[B0(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
seq 10 10 : (={vx0, vx1, vy, vz, vw} /\ vx0{2} = g ^ x0{2} /\ vx1{2} = g ^ x1{2} /\
             vy{2} = g ^ y{2} /\ vz{2} = g ^ z{2} /\ vw{2} = g ^ w{2} /\
             ={glob A}).
+ by auto.
call (_: ={glob A, x0, x1, y, z, w} ==> ={res}); first by sim.
by auto.
qed.

lemma a1_b1 (A <: Adv5) &m :
  Pr[A1(A).main() @ &m : res] = Pr[B1(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
seq 10 10 : (={vx0, vx1, vy, vz, vw} /\ vx0{2} = g ^ x0{2} /\ vx1{2} = g ^ x1{2} /\
             vy{2} = g ^ y{2} /\ vz{2} = g ^ z{2} /\ vw{2} = g ^ w{2} /\
             ={glob A}).
+ by auto.
call (_: ={glob A, x0, x1, y, z, w} ==> ={res}); first by sim.
by auto.
qed.

module W2T (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z, w, bt, gA, vx0, vx1, vy, vz, vw;
    x0 <$ dt; x1 <$ dt; y <$ dt; z <$ dt; w <$ dt;
    vx0 <- g ^ x0; vx1 <- g ^ x1; vy <- g ^ y; vz <- g ^ z; vw <- g ^ w;
    bt <$ dbool;
    if (bt) { gA <@ A.guess(vx0, vx1, vy, vw, vz); }
    else    { gA <@ A.guess(vx0, vx1, vy, vz, vw); }
    return (bt <> gA);
  }
}.

lemma w2t_eq (A <: Adv5) &m :
  Pr[W2(A).work(true) @ &m : res] = Pr[W2T(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} /\ bb{1} = true ==> ={res}) => //.
proc.
inline{1} W2(A).work.
seq 3 3 : (={x0, x1, y} /\ bb{1} = true /\ ={glob A}).
+ by auto.
if{1}.
+ sim.
+ conseq (_: false ==> _)=> // ?? [#] //.
qed.

lemma w2t_eq_randb (A <: Adv5) &m :
  Pr[W2T(A).main() @ &m : res] =
  Pr[MB.M.Rand(Wb(A)).main() @ &m : snd res].
proof.
byequiv (_: ={glob A} ==> res{1} = res{2}.`2) => //.
proc.
inline{2} MB.M.Rand(Wb(A)).main Wb(A).work.
wp.
simplify.
swap{2} [1..2] 2.
swap{2} [3..4] 2.
swap{2} [5..6] 2.
swap{2} [7..8] 2.
swap{2} [9..10] 2.
sim.
qed.

lemma wdt : weight dt = 1%r.
proof. by apply dt_ll. qed.

lemma wb_true (A <: Adv5) &m :
  Pr[Wb(A).work(true) @ &m : res] = Pr[A1(A).main() @ &m : !res].
proof.
byequiv (_: ={glob A} /\ bt{1} = true ==> res{1} = !res{2}) => //.
proc.
seq 10 10 : (={x0, x1, y, z, w, vx0, vx1, vy, vz, vw} /\ bt{1} = true /\ ={glob A}).
+ by auto.
if{1}.
+ call (_: ={glob A, x0, x1, y, z, w} ==> ={res}); first by sim.
  by skip => />; move=> rr; case rr.
+ conseq (_: false ==> _)=> // ?? [#] //.
qed.

lemma wb_false (A <: Adv5) &m :
  Pr[Wb(A).work(false) @ &m : res] = Pr[A0(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} /\ bt{1} = false ==> ={res}) => //.
proc.
seq 10 10 : (={x0, x1, y, z, w, vx0, vx1, vy, vz, vw} /\ bt{1} = false /\ ={glob A}).
+ by auto.
if{1}.
+ conseq (_: false ==> _)=> // ?? [#] //.
+ call (_: ={glob A, x0, x1, y, z, w} ==> ={res}); first by sim.
  by skip => />; move=> rr; case rr.
qed.

lemma b0_ll (A <: Adv5) &m :
  islossless A.guess => Pr[B0(A).main() @ &m : true] = 1%r.
proof.
move=> Hll.
byphoare (_: true ==> true) => //.
proc.
call Hll.
wp.
rnd; rnd; rnd; rnd; rnd.
skip => />.
by rewrite wdt.
qed.

lemma a1_b1_not (A <: Adv5) &m :
  Pr[A1(A).main() @ &m : !res] = Pr[B1(A).main() @ &m : !res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
seq 10 10 : (={vx0, vx1, vy, vz, vw} /\ vx0{2} = g ^ x0{2} /\ vx1{2} = g ^ x1{2} /\
             vy{2} = g ^ y{2} /\ vz{2} = g ^ z{2} /\ vw{2} = g ^ w{2} /\
             ={glob A}).
+ by auto.
call (_: ={glob A, x0, x1, y, z, w} ==> ={res}); first by sim.
by auto.
qed.

lemma swap_view_not (A <: Adv5) &m :
  Pr[B0(A).main() @ &m : !res] = Pr[B1(A).main() @ &m : !res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
swap{2} 4 1.
sim.
qed.

lemma w2_false_not (A <: Adv5) &m :
  Pr[W2(A).work(false) @ &m : !res] = Pr[G_order_p(A).main() @ &m : !res].
proof.
byequiv (_: ={glob A} /\ bb{1} = false ==> ={res}) => //.
proc.
seq 3 3 : (={x0, x1, y} /\ bb{1} = false /\ ={glob A}).
+ by auto.
if{1}.
+ conseq (_: false ==> _)=> // ?? [#] //.
+ sim.
qed.

lemma w2_true_half (A <: Adv5) &m :
  islossless A.guess =>
  Pr[W2(A).work(true) @ &m : res] = 1%r/2%r.
proof.
move=> Hll.
rewrite (w2t_eq A &m) (w2t_eq_randb A &m).
have Hmean := MB.Mean (Wb(A)) &m (fun b gW r => r).
rewrite Hmean.
rewrite (wb_true A &m) (wb_false A &m).
rewrite (a1_b1_not A &m) (a0_b0 A &m).
rewrite -(swap_view_not A &m).
have Hnot : Pr[B0(A).main() @ &m : !res] = 1%r - Pr[B0(A).main() @ &m : res].
  by rewrite Pr[mu_not] (b0_ll A &m Hll).
rewrite Hnot.
by ring.
qed.

lemma w2_false_ll (A <: Adv5) &m :
  islossless A.guess => Pr[W2(A).work(false) @ &m : true] = 1%r.
proof.
move=> Hll.
byphoare (_: true ==> true) => //.
proc.
by islossless.
qed.

lemma unobs2 (A <: Adv5) &m :
  islossless A.guess =>
  Pr[G_two_p(B2_p(A)).main() @ &m : res]
  = (1%r/2%r) * Pr[G_order_p(A).main() @ &m : !res] + 1%r/4%r.
proof.
move=> Hll.
rewrite (g_two_eq_v A &m) (g_two_v_eq_rand A &m).
have Hl := w2_false_ll A &m Hll.
have Hsb := Sample_bool_lossless (W2(A)) &m Hl.
have Hrand :
  Pr[MB.M.Rand(W2(A)).main() @ &m : res.`1 = res.`2]
  = 1%r/2%r + 1%r/2%r *
      (Pr[W2(A).work(true) @ &m : res] - Pr[W2(A).work(false) @ &m : res]).
+ by rewrite -Hsb; ring.
rewrite Hrand (w2_true_half A &m Hll).
have Hcomp :
  Pr[W2(A).work(false) @ &m : res] = 1%r - Pr[G_order_p(A).main() @ &m : !res].
+ have H1 :
    Pr[W2(A).work(false) @ &m : !res]
    = Pr[W2(A).work(false) @ &m : true] - Pr[W2(A).work(false) @ &m : res].
    by rewrite Pr[mu_not].
  rewrite (w2_false_not A &m) Hl in H1.
  by rewrite H1; ring.
rewrite Hcomp.
by field.
qed.


(* ===================================================================== *)
(*  MECHANISED unobs3 (equation proved; normal-form games)               *)
(* ===================================================================== *)

module G_two_q (A : Adv5) = {
  proc main() : bool = {
    var x, r, x0, x1, y, z0, w, z, e;
    x <$ dbool;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt;
    if (x) { r <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ e); }
    else   { r <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z0, g ^ w); }
    return (x = r);
  }
}.

module G2W (A : Adv5) = {
  proc work(bb : bool) : bool = {
    var r, x0, x1, y, z0, w, z, e;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt;
    if (bb) { r <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ e); }
    else    { r <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z0, g ^ w); }
    return r;
  }
}.

module G_two_qv (A : Adv5) = {
  proc main() : bool = {
    var x, bb, r, x0, x1, y, z0, w, z, e;
    x <$ dbool;
    bb <- x;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt;
    if (bb) { r <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ e); }
    else    { r <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z0, g ^ w); }
    return (x = r);
  }
}.

lemma g2_eq_v (A <: Adv5) &m :
  Pr[G_two_q(A).main() @ &m : res] = Pr[G_two_qv(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
sim.
qed.

lemma g2_eq_rand (A <: Adv5) &m :
  Pr[G_two_qv(A).main() @ &m : res] =
  Pr[MB.M.Rand(G2W(A)).main() @ &m : res.`1 = res.`2].
proof.
byequiv (_: ={glob A} ==> res{1} = (res{2}.`1 = res{2}.`2)) => //.
proc.
inline{2} MB.M.Rand(G2W(A)).main G2W(A).work.
wp.
simplify.
sim.
qed.

lemma g2w_false_ll (A <: Adv5) &m :
  islossless A.guess => Pr[G2W(A).work(false) @ &m : true] = 1%r.
proof.
move=> Hll.
byphoare (_: true ==> true) => //.
proc.
by islossless.
qed.

lemma g2_split (A <: Adv5) &m :
  islossless A.guess =>
  Pr[G_two_q(A).main() @ &m : res]
  = 1%r/2%r * (Pr[G2W(A).work(true) @ &m : res]
             + Pr[G2W(A).work(false) @ &m : !res]).
proof.
move=> Hll.
rewrite (g2_eq_v A &m) (g2_eq_rand A &m).
have Hl := g2w_false_ll A &m Hll.
have Hsb := Sample_bool_lossless (G2W(A)) &m Hl.
have Hrand :
  Pr[MB.M.Rand(G2W(A)).main() @ &m : res.`1 = res.`2]
  = 1%r/2%r + 1%r/2%r *
      (Pr[G2W(A).work(true) @ &m : res] - Pr[G2W(A).work(false) @ &m : res]).
+ by rewrite -Hsb; ring.
rewrite Hrand.
have Hcomp : Pr[G2W(A).work(false) @ &m : res] = 1%r - Pr[G2W(A).work(false) @ &m : !res].
+ have H1 :
    Pr[G2W(A).work(false) @ &m : !res]
    = Pr[G2W(A).work(false) @ &m : true] - Pr[G2W(A).work(false) @ &m : res].
    by rewrite Pr[mu_not].
  rewrite Hl in H1.
  by rewrite H1; ring.
rewrite Hcomp.
ring.
qed.

(* ----------------  Cross game and branch workers  ---------------- *)

module Cross (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z0, w, z, e, gA;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt;
    gA <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z);
    return gA;
  }
}.

module WT (A : Adv5) = {
  proc work(bt : bool) : bool = {
    var x0, x1, y, z0, w, z, e, gp;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt;
    if (bt) { gp <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ e); }
    else    { gp <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z); }
    return gp;
  }
}.

module WF (A : Adv5) = {
  proc work(bt : bool) : bool = {
    var x0, x1, y, z0, w, z, e, gp;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt;
    if (bt) { gp <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z); }
    else    { gp <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z0, g ^ w); }
    return gp;
  }
}.

module W3T (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z0, w, z, e, bt, gp;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt; bt <$ dbool;
    if (bt) { gp <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ e); }
    else    { gp <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z); }
    return gp;
  }
}.

module W3F (A : Adv5) = {
  proc main() : bool = {
    var x0, x1, y, z0, w, z, e, bt, gp;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt; bt <$ dbool;
    if (bt) { gp <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z); }
    else    { gp <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z0, g ^ w); }
    return gp;
  }
}.

(* ----------------  DDH / B3 normal form  ---------------- *)

module G_ddh_q (A : Adv5) = {
  proc main() : bool = {
    var x, bb, x0, x1, y, z0, w, z, e, bt, gp;
    x <$ dbool;
    bb <- x;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    if (bb) {
      z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt; bt <$ dbool;
      if (bt) { gp <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ e); }
      else    { gp <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z); }
    } else {
      z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt; bt <$ dbool;
      if (bt) { gp <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z); }
      else    { gp <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z0, g ^ w); }
    }
    return (x = gp);
  }
}.

module W3 (A : Adv5) = {
  proc work(bb : bool) : bool = {
    var x0, x1, y, z0, w, z, e, bt, gp;
    x0 <$ dt; x1 <$ dt; y <$ dt;
    if (bb) {
      z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt; bt <$ dbool;
      if (bt) { gp <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z, g ^ e); }
      else    { gp <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z); }
    } else {
      z0 <- x0 * y; w <- x1 * y; z <$ dt; e <$ dt; bt <$ dbool;
      if (bt) { gp <@ A.guess(g ^ x1, g ^ x0, g ^ y, g ^ w, g ^ z); }
      else    { gp <@ A.guess(g ^ x0, g ^ x1, g ^ y, g ^ z0, g ^ w); }
    }
    return gp;
  }
}.

lemma g_ddh_eq_rand (A <: Adv5) &m :
  Pr[G_ddh_q(A).main() @ &m : res] =
  Pr[MB.M.Rand(W3(A)).main() @ &m : res.`1 = res.`2].
proof.
byequiv (_: ={glob A} ==> res{1} = (res{2}.`1 = res{2}.`2)) => //.
proc.
inline{2} MB.M.Rand(W3(A)).main W3(A).work.
wp.
simplify.
sim.
qed.

lemma w3_false_ll (A <: Adv5) &m :
  islossless A.guess => Pr[W3(A).work(false) @ &m : true] = 1%r.
proof.
move=> Hll.
byphoare (_: true ==> true) => //.
proc.
by islossless.
qed.

lemma gddh_split (A <: Adv5) &m :
  islossless A.guess =>
  Pr[G_ddh_q(A).main() @ &m : res]
  = 1%r/2%r + 1%r/2%r *
      (Pr[W3(A).work(true) @ &m : res] - Pr[W3(A).work(false) @ &m : res]).
proof.
move=> Hll.
rewrite (g_ddh_eq_rand A &m).
have Hl := w3_false_ll A &m Hll.
have Hsb := Sample_bool_lossless (W3(A)) &m Hl.
by rewrite -Hsb; ring.
qed.

lemma wt_true (A <: Adv5) &m :
  Pr[WT(A).work(true) @ &m : res] = Pr[G2W(A).work(true) @ &m : res].
proof.
byequiv (_: ={glob A} /\ bt{1} = true /\ bb{2} = true ==> ={res}) => //.
proc.
seq 7 7 : (={x0, x1, y, z0, w, z, e} /\ bt{1} = true /\ bb{2} = true /\ ={glob A}).
+ by auto.
if => //.
+ sim.
+ conseq (_: false ==> _)=> // ?? [#] //.
qed.

lemma wt_false (A <: Adv5) &m :
  Pr[WT(A).work(false) @ &m : res] = Pr[Cross(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} /\ bt{1} = false ==> ={res}) => //.
proc.
seq 7 7 : (={x0, x1, y, z0, w, z, e} /\ bt{1} = false /\ ={glob A}).
+ by auto.
if{1} => //.
+ conseq (_: false ==> _)=> // ?? [#] //.
+ sim.
qed.

lemma wf_true (A <: Adv5) &m :
  Pr[WF(A).work(true) @ &m : res] = Pr[Cross(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} /\ bt{1} = true ==> ={res}) => //.
proc.
seq 7 7 : (={x0, x1, y, z0, w, z, e} /\ bt{1} = true /\ ={glob A}).
+ by auto.
if{1} => //.
+ sim.
+ conseq (_: false ==> _)=> // ?? [#] //.
qed.

lemma wf_false (A <: Adv5) &m :
  Pr[WF(A).work(false) @ &m : res] = Pr[G2W(A).work(false) @ &m : res].
proof.
byequiv (_: ={glob A} /\ bt{1} = false /\ bb{2} = false ==> ={res}) => //.
proc.
seq 7 7 : (={x0, x1, y, z0, w, z, e} /\ bt{1} = false /\ bb{2} = false /\ ={glob A}).
+ by auto.
if => //.
+ conseq (_: false ==> _)=> // ?? [#] //.
+ sim.
qed.

lemma w3t_eq (A <: Adv5) &m :
  Pr[W3(A).work(true) @ &m : res] = Pr[W3T(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} /\ bb{1} = true ==> ={res}) => //.
proc.
seq 3 3 : (={x0, x1, y} /\ bb{1} = true /\ ={glob A}).
+ by auto.
if{1} => //.
+ sim.
+ conseq (_: false ==> _)=> // ?? [#] //.
qed.

lemma w3f_eq (A <: Adv5) &m :
  Pr[W3(A).work(false) @ &m : res] = Pr[W3F(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} /\ bb{1} = false ==> ={res}) => //.
proc.
seq 3 3 : (={x0, x1, y} /\ bb{1} = false /\ ={glob A}).
+ by auto.
if{1} => //.
+ conseq (_: false ==> _)=> // ?? [#] //.
+ sim.
qed.

lemma w3t_rand (A <: Adv5) &m :
  Pr[W3T(A).main() @ &m : res] =
  Pr[MB.M.Rand(WT(A)).main() @ &m : snd res].
proof.
byequiv (_: ={glob A} ==> res{1} = res{2}.`2) => //.
proc.
inline{2} MB.M.Rand(WT(A)).main WT(A).work.
wp.
simplify.
swap{2} [1..2] 2.
swap{2} [3..4] 2.
swap{2} [5..6] 2.
swap{2} 8 1.
swap{2} 7 1.
sim.
qed.

lemma w3f_rand (A <: Adv5) &m :
  Pr[W3F(A).main() @ &m : res] =
  Pr[MB.M.Rand(WF(A)).main() @ &m : snd res].
proof.
byequiv (_: ={glob A} ==> res{1} = res{2}.`2) => //.
proc.
inline{2} MB.M.Rand(WF(A)).main WF(A).work.
wp.
simplify.
swap{2} [1..2] 2.
swap{2} [3..4] 2.
swap{2} [5..6] 2.
swap{2} 8 1.
swap{2} 7 1.
sim.
qed.

lemma w3_true_decomp (A <: Adv5) &m :
  Pr[W3(A).work(true) @ &m : res]
  = 1%r/2%r * (Pr[G2W(A).work(true) @ &m : res]
             + Pr[Cross(A).main() @ &m : res]).
proof.
rewrite (w3t_eq A &m) (w3t_rand A &m).
have Hmean := MB.Mean (WT(A)) &m (fun b gW r => r).
rewrite Hmean.
rewrite (wt_true A &m) (wt_false A &m).
ring.
qed.

lemma w3_false_decomp (A <: Adv5) &m :
  Pr[W3(A).work(false) @ &m : res]
  = 1%r/2%r * (Pr[Cross(A).main() @ &m : res]
             + Pr[G2W(A).work(false) @ &m : res]).
proof.
rewrite (w3f_eq A &m) (w3f_rand A &m).
have Hmean := MB.Mean (WF(A)) &m (fun b gW r => r).
rewrite Hmean.
rewrite (wf_true A &m) (wf_false A &m).
ring.
qed.

lemma unobs3 (A <: Adv5) &m :
  islossless A.guess =>
  Pr[G_ddh_q(A).main() @ &m : res]
  = (1%r/2%r) * Pr[G_two_q(A).main() @ &m : res] + 1%r/4%r.
proof.
move=> Hll.
rewrite (gddh_split A &m Hll).
rewrite (w3_true_decomp A &m) (w3_false_decomp A &m).
have Hl := g2w_false_ll A &m Hll.
have Hcomp : Pr[G2W(A).work(false) @ &m : res] = 1%r - Pr[G2W(A).work(false) @ &m : !res].
+ have H1 :
    Pr[G2W(A).work(false) @ &m : !res]
    = Pr[G2W(A).work(false) @ &m : true] - Pr[G2W(A).work(false) @ &m : res].
    by rewrite Pr[mu_not].
  rewrite Hl in H1.
  by rewrite H1; ring.
rewrite Hcomp (g2_split A &m Hll).
by field.
qed.

(* Exact hit probability when the reduction guesses an independent uniform
   user and an independent uniform eligible RP-pair. *)
clone MFinite as HUsers.
clone MFinite as HRPPairs.

op same_target_guess
  (pair : (HUsers.t * HRPPairs.t) * (HUsers.t * HRPPairs.t)) =
  pair.`2 = pair.`1.

lemma guessed_target_probability (u : HUsers.t) (r : HRPPairs.t) :
  mu (HUsers.dunifin `*` HRPPairs.dunifin) (pred1 (u,r)) =
  (1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r).
proof.
by rewrite dprod1E HUsers.dunifin1E HRPPairs.dunifin1E.
qed.

(* If the target is selected independently of the reduction's uniform guess,
   even an arbitrary randomized target selector has the same exact hit rate. *)
lemma independent_target_guess_probability
  (targets : (HUsers.t * HRPPairs.t) distr) :
  is_lossless targets =>
  mu (dlet targets (fun target =>
       dmap (HUsers.dunifin `*` HRPPairs.dunifin)
         (fun guess => (target,guess))))
    same_target_guess =
  (1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r).
proof.
move=> Hll.
rewrite dletE.
have Hpoint : forall (target : HUsers.t * HRPPairs.t),
  mu (dmap (HUsers.dunifin `*` HRPPairs.dunifin)
        (fun guess => (target,guess)))
    same_target_guess =
  (1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r).
+ move=> target; case: target => u r.
  rewrite dmapE /(\o) /=.
  exact (guessed_target_probability u r).
have Hsum :
  sum (fun target => mu1 targets target *
    mu (dmap (HUsers.dunifin `*` HRPPairs.dunifin)
      (fun guess => (target,guess))) same_target_guess) =
  sum (fun target => mu1 targets target *
    ((1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r))).
+ apply eq_sum=> target.
  change (mu1 targets target *
    mu (dmap (HUsers.dunifin `*` HRPPairs.dunifin)
      (fun guess => (target,guess))) same_target_guess =
    mu1 targets target *
      ((1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r))).
  by rewrite (Hpoint target).
rewrite Hsum sumZr -weightE (is_losslessP _ Hll).
by ring.
qed.

(* Adaptive target selection is no better than a uniform guess if the view
   shown to the selector is independent of the hidden target.  `view` is an
   abstract finite oracle transcript; the theorem deliberately exposes the
   exact independence premise that the concrete PARTUNOBS oracle simulation
   still has to establish. *)
clone MFinite as HViews.

op selected_target_hit
  (select : HViews.t -> HUsers.t * HRPPairs.t)
  (p : HViews.t * (HUsers.t * HRPPairs.t)) =
  p.`2 = select p.`1.

lemma adaptive_target_hit_probability
  (views : HViews.t distr)
  (select : HViews.t -> HUsers.t * HRPPairs.t) :
  is_lossless views =>
  mu (dlet views (fun view =>
       dmap (HUsers.dunifin `*` HRPPairs.dunifin)
         (fun hidden => (view, hidden))))
    (selected_target_hit select) =
  (1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r).
proof.
move=> Hll.
rewrite dletE.
have Hpoint : forall (view : HViews.t),
  mu (dmap (HUsers.dunifin `*` HRPPairs.dunifin)
        (fun hidden => (view, hidden)))
    (selected_target_hit select) =
  (1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r).
+ move=> view.
  rewrite dmapE /selected_target_hit /(\o) /=.
  have Hpred :
    (fun hidden : HUsers.t * HRPPairs.t =>
       selected_target_hit select (view, hidden)) =
    pred1 (select view).
  + apply fun_ext => hidden.
    by rewrite /selected_target_hit /pred1.
  rewrite Hpred.
  case: (select view) => u r.
  exact (guessed_target_probability u r).
have Hsum :
  sum (fun view => mu1 views view *
    mu (dmap (HUsers.dunifin `*` HRPPairs.dunifin)
      (fun hidden => (view, hidden))) (selected_target_hit select)) =
  sum (fun view => mu1 views view *
    ((1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r))).
+ apply eq_sum=> view.
  change (mu1 views view *
    mu (dmap (HUsers.dunifin `*` HRPPairs.dunifin)
      (fun hidden => (view, hidden))) (selected_target_hit select) =
    mu1 views view *
      ((1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r))).
  by rewrite (Hpoint view).
rewrite Hsum sumZr -weightE (is_losslessP _ Hll).
by ring.
qed.

(* If conditioning on the reduction's hidden user/RP-pair guess leaves the
   entire view distribution unchanged, then even a transcript-adaptive
   target selector has only the uniform-guess hit probability. *)
lemma target_conditioned_views_hide_guess_probability
  (common_views : HViews.t distr)
  (views_for_target : (HUsers.t * HRPPairs.t) -> HViews.t distr)
  (select : HViews.t -> HUsers.t * HRPPairs.t) :
  is_lossless common_views =>
  (forall target, views_for_target target = common_views) =>
  mu (dlet (HUsers.dunifin `*` HRPPairs.dunifin)
       (fun target => dmap (views_for_target target)
         (fun view => (view,target))))
    (selected_target_hit select) =
  (1%r / HUsers.Support.card%r) * (1%r / HRPPairs.Support.card%r).
proof.
move=> Hll Hsame.
have Hfamily :
  (fun target => dmap (views_for_target target)
    (fun view => (view,target))) ==
  (fun target => dmap common_views
    (fun view => (view,target))).
+ move=> target; by rewrite (Hsame target).
have Hjoint :
  dlet (HUsers.dunifin `*` HRPPairs.dunifin)
    (fun target => dmap (views_for_target target)
      (fun view => (view,target))) =
  dlet common_views
    (fun view => dmap (HUsers.dunifin `*` HRPPairs.dunifin)
      (fun target => (view,target))).
+ have Hsame_family :
    dlet (HUsers.dunifin `*` HRPPairs.dunifin)
      (fun target => dmap (views_for_target target)
        (fun view => (view,target))) =
    dlet (HUsers.dunifin `*` HRPPairs.dunifin)
      (fun target => dmap common_views (fun view => (view,target))).
  + apply eq_dlet; first by [].
    exact Hfamily.
  have Hswap :
    dlet (HUsers.dunifin `*` HRPPairs.dunifin)
      (fun target => dmap common_views (fun view => (view,target))) =
    dlet common_views
      (fun view => dmap (HUsers.dunifin `*` HRPPairs.dunifin)
        (fun target => (view,target))).
  + rewrite /dmap.
    exact (dlet_swap (HUsers.dunifin `*` HRPPairs.dunifin)
      common_views (fun target view => dunit (view,target))).
  by rewrite Hsame_family Hswap.
rewrite Hjoint.
exact (adaptive_target_hit_probability common_views select Hll).
qed.
