(* ===================================================================== *)
(*  Original-game bridges for PartialUnobservability.ec                  *)
(*                                                                       *)
(*  The original modules are the paper-near G_order/G_two/G_ddh and the  *)
(*  reductions B2/B3.  The lemmas below relate them by program           *)
(*  equivalence to the normal forms in which unobs2/unobs3 were proved.  *)
(*  No game equation is taken as a premise.                              *)
(* ===================================================================== *)

require import AllCore Distr DBool StdOrder.
require import SampleBool.
require import PartialUnobservability.
import RealOrder.
import DH.DDH DH.G DH.GP DH.FD DH.GP.ZModE.
import DBool.Biased.

(* Procedure-level comparison avoids conflating B2.guess's local g' with
   the distinct local g' of the enclosing original G_two. *)
lemma b2_original_normal (A <: Adv5) :
  equiv [B2(A).guess ~ B2_p(A).guess : ={glob A, arg} ==> ={res}].
proof.
proc.
sim.
qed.

(* Only local naming and exposure of intermediate values. *)
lemma bridge_unobs2_reduction (A <: Adv5) &m :
  Pr[G_two(B2(A)).main() @ &m : res] =
  Pr[G_two_p(B2_p(A)).main() @ &m : res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
seq 5 5 : (={glob A, x0, x1, y, z, w} /\ b{1} = x{2}).
+ by sim.
call (b2_original_normal A).
skip => />.
move=> &2 r; case r; case (x{!2}).
+ by [].
+ by [].
+ by [].
+ by [].
qed.

(* G_order_p returns the XOR bit.  Its negation is exactly the UPPIT win
   predicate; this theorem deliberately keeps the !res polarity explicit. *)
lemma bridge_unobs2_order (A <: Adv5) &m :
  Pr[G_order(A).main() @ &m : res] =
  Pr[G_order_p(A).main() @ &m : !res].
proof.
byequiv (_: ={glob A} ==> res{1} = !res{2}) => //.
proc.
swap{1} 1 3.
swap{2} [4..10] 1.
seq 4 4 : (={glob A, x0, x1, y} /\ b{1} = bt{2}).
+ by sim.
sp 0 7.
if{2}.
+ call (_: ={glob A, arg} ==> ={res});
    first by sim.
  by skip => />; move=> &2 _ r; case r.
+ call (_: ={glob A, arg} ==> ={res});
    first by sim.
  by skip => />; move=> &2 _ r; case r.
qed.

(* Eager sampling of the two independent random-branch exponents is
   distribution-preserving, including in the real branch where they are
   unused by the adversary call. *)
lemma bridge_unobs3_two (A <: Adv5) &m :
  Pr[G_two(A).main() @ &m : res] =
  Pr[G_two_q(A).main() @ &m : res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc.
seq 4 4 : (={glob A, x0, x1, y} /\ b{1} = x{2}).
+ by sim.
sp 0 2.
if{1}.
+ seq 2 2 : (={glob A, x0, x1, y, z} /\ w{1} = e{2} /\
               b{1} = x{2} /\ b{1}).
  + by rnd; rnd.
  if{2}.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    by skip => />; move=> &2 _ r; case r.
  + conseq (_: false ==> _)=> // ?? [#] //.
+ sp 2 0.
  seq 0 2 : (={glob A, x0, x1, y} /\ z{1} = z0{2} /\ w{1} = w{2} /\
               b{1} = x{2} /\ !b{1}).
  + rnd{2}.
    auto => />.
  if{2}.
  + conseq (_: false ==> _)=> // ?? [#] //.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    by skip => />; move=> &2 _ r; case r.
qed.

(* Fixed-DDH-bit worker for the /literal/ original composition. *)
module OW3 (A : Adv5) = {
  proc work(bb : bool) : bool = {
    var x, y, z, bt, v, w, gp, vx, vy, vz;
    x <$ dt; y <$ dt;
    if (bb) { z <$ dt; } else { z <- x * y; }
    vx <- g ^ x; vy <- g ^ y; vz <- g ^ z;
    bt <$ dbool; v <$ dt; w <$ dt;
    if (bt) { gp <@ A.guess(vx, g ^ v, vy, vz, g ^ w); }
    else    { gp <@ A.guess(g ^ v, vx, vy, vy ^ v, vz); }
    return gp;
  }
}.

lemma original_ddh_rand (A <: Adv5) &m :
  Pr[G_ddh(B3(A)).main() @ &m : res] =
  Pr[MB.M.Rand(OW3(A)).main() @ &m : res.`1 = res.`2].
proof.
byequiv (_: ={glob A} ==> res{1} = (res{2}.`1 = res{2}.`2)) => //.
proc.
inline{1} B3(A).guess.
inline{2} MB.M.Rand(OW3(A)).main OW3(A).work.
seq 1 1 : (={glob A} /\ b{1} = x{2}).
+ by rnd.
sp 0 1.
wp.
simplify.
seq 1 1 : (={glob A} /\ b{1} = x{2} /\ bb{2} = x{2} /\ x{1} = x0{2}).
+ by rnd.
seq 1 1 : (={glob A, y} /\ b{1} = x{2} /\ bb{2} = x{2} /\ x{1} = x0{2}).
+ by rnd.
if => //.
+ seq 1 1 : (={glob A, y, z} /\ b{1} = x{2} /\ bb{2} = x{2} /\ x{1} = x0{2}).
  + by rnd.
  sp 3 3.
  seq 3 3 : (={glob A, y, z, bt, v, w} /\ x{1} = x0{2} /\
               b{1} = x{2} /\ X{1} = vx{2} /\ Y{1} = vy{2} /\ Z{1} = vz{2}).
  + by rnd; rnd; rnd.
  if => //.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    skip => />; move=> &2 _ r; case r; case (x{!2}).
    + by [].
    + by [].
    + by [].
    + by [].
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    skip => />; move=> &2 _ r; case r; case (x{!2}).
    + by [].
    + by [].
    + by [].
    + by [].
+ sp 4 4.
  seq 3 3 : (={glob A, y, z, bt, v, w} /\ x{1} = x0{2} /\
               b{1} = x{2} /\ X{1} = vx{2} /\ Y{1} = vy{2} /\ Z{1} = vz{2}).
  + by rnd; rnd; rnd.
  if => //.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    skip => />; move=> &2 _ r; case r; case (x{!2}).
    + by [].
    + by [].
    + by [].
    + by [].
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    skip => />; move=> &2 _ r; case r; case (x{!2}).
    + by [].
    + by [].
    + by [].
    + by [].
qed.

lemma ow3_false_ll (A <: Adv5) &m :
  islossless A.guess => Pr[OW3(A).work(false) @ &m : true] = 1%r.
proof.
move=> Hll.
byphoare (_: true ==> true) => //.
proc.
by islossless.
qed.

(* The random DDH branch uses the identity coupling x=x0, v=x1. *)
lemma ow3_true_w3 (A <: Adv5) &m :
  Pr[OW3(A).work(true) @ &m : res] = Pr[W3(A).work(true) @ &m : res].
proof.
byequiv (_: ={glob A} /\ bb{1} = true /\ bb{2} = true ==> ={res}) => //.
proc.
swap{1} [2..7] 1.
swap{1} 8 1.
seq 3 3 : (={glob A, y} /\ x{1} = x0{2} /\ v{1} = x1{2} /\
             bb{1} = bb{2} /\ bb{1} = true).
+ by rnd; rnd; rnd.
if => //.
+ sp 0 2.
  seq 1 1 : (={glob A, y, z} /\ x{1} = x0{2} /\ v{1} = x1{2} /\
               w{2} = x1{2} * y{2}).
  + by rnd.
  sp 3 0.
  seq 2 2 : (={glob A, y, z, bt} /\ x{1} = x0{2} /\
               v{1} = x1{2} /\ w{1} = e{2} /\
               vx{1} = g ^ x0{2} /\ vy{1} = g ^ y{2} /\
               vz{1} = g ^ z{2} /\ w{2} = x1{2} * y{2}).
  + by rnd; rnd.
  if => //.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    by auto.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    auto => />.
    move=> &2 _; rewrite -expM.
    have -> : y{2} * x1{2} = x1{2} * y{2} by algebra.
    by [].
+ conseq (_: false ==> _)=> // ?? [#] //.
qed.

(* The real DDH branch swaps x/v relative to x0/x1.  Sampling the two
   independent right-hand exponents in the opposite order implements that
   coupling exactly.  The extra right-hand random value e is unused. *)
lemma ow3_false_w3 (A <: Adv5) &m :
  Pr[OW3(A).work(false) @ &m : res] = Pr[W3(A).work(false) @ &m : res].
proof.
byequiv (_: ={glob A} /\ bb{1} = false /\ bb{2} = false ==> ={res}) => //.
proc.
swap{1} [2..7] 1.
swap{1} 8 1.
swap{2} 1 1.
seq 3 3 : (={glob A, y} /\ x{1} = x1{2} /\ v{1} = x0{2} /\
             bb{1} = bb{2} /\ bb{1} = false).
+ by rnd; rnd; rnd.
if => //.
+ conseq (_: false ==> _)=> // ?? [#] //.
+ sp 4 0.
  sp 0 2.
  seq 1 1 : (={glob A, y} /\ x{1} = x1{2} /\ v{1} = x0{2} /\
               z{1} = w{2} /\ w{1} = z{2} /\
               vx{1} = g ^ x1{2} /\ vy{1} = g ^ y{2} /\
               vz{1} = g ^ w{2} /\ z0{2} = v{1} * y{2}).
  + by rnd.
  seq 0 1 : (={glob A, y} /\ x{1} = x1{2} /\ v{1} = x0{2} /\
               z{1} = w{2} /\ w{1} = z{2} /\
               vx{1} = g ^ x1{2} /\ vy{1} = g ^ y{2} /\
               vz{1} = g ^ w{2} /\ z0{2} = v{1} * y{2}).
  + rnd{2}.
    auto => />.
  seq 1 1 : (={glob A, y, bt} /\ x{1} = x1{2} /\ v{1} = x0{2} /\
               z{1} = w{2} /\ w{1} = z{2} /\
               vx{1} = g ^ x1{2} /\ vy{1} = g ^ y{2} /\
               vz{1} = g ^ w{2} /\ z0{2} = v{1} * y{2}).
  + by rnd.
  if => //.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    by auto.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    auto => />.
    move=> &2 _; rewrite -expM.
    have -> : y{2} * x0{2} = x0{2} * y{2} by algebra.
    by [].
qed.

lemma bridge_unobs3_reduction (A <: Adv5) &m :
  islossless A.guess =>
  Pr[G_ddh(B3(A)).main() @ &m : res] =
  Pr[G_ddh_q(A).main() @ &m : res].
proof.
move=> Hll.
rewrite (original_ddh_rand A &m) (g_ddh_eq_rand A &m).
have Ho := Sample_bool_lossless (OW3(A)) &m (ow3_false_ll A &m Hll).
have Hq := Sample_bool_lossless (W3(A)) &m (w3_false_ll A &m Hll).
have Hsum :
  Pr[MB.M.Rand(OW3(A)).main() @ &m : res.`1 = res.`2] - 1%r/2%r =
  Pr[MB.M.Rand(W3(A)).main() @ &m : res.`1 = res.`2] - 1%r/2%r.
+ by rewrite Ho (ow3_true_w3 A &m) (ow3_false_w3 A &m) -Hq.
have Hadd :
  (Pr[MB.M.Rand(OW3(A)).main() @ &m : res.`1 = res.`2] - 1%r/2%r) + 1%r/2%r =
  (Pr[MB.M.Rand(W3(A)).main() @ &m : res.`1 = res.`2] - 1%r/2%r) + 1%r/2%r.
+ by rewrite Hsum.
have -> :
  Pr[MB.M.Rand(OW3(A)).main() @ &m : res.`1 = res.`2] =
  Pr[MB.M.Rand(OW3(A)).main() @ &m : res.`1 = res.`2] - 1%r/2%r + 1%r/2%r
  by ring.
by rewrite Hadd; ring.
qed.

lemma original_unobs2 (A <: Adv5) &m :
  islossless A.guess =>
  Pr[G_two(B2(A)).main() @ &m : res]
  = (1%r/2%r) * Pr[G_order(A).main() @ &m : res] + 1%r/4%r.
proof.
move=> Hll.
rewrite (bridge_unobs2_reduction A &m) (bridge_unobs2_order A &m).
exact (unobs2 A &m Hll).
qed.

lemma original_unobs3 (A <: Adv5) &m :
  islossless A.guess =>
  Pr[G_ddh(B3(A)).main() @ &m : res]
  = (1%r/2%r) * Pr[G_two(A).main() @ &m : res] + 1%r/4%r.
proof.
move=> Hll.
rewrite (bridge_unobs3_reduction A &m Hll) (bridge_unobs3_two A &m).
exact (unobs3 A &m Hll).
qed.

lemma original_unobs2_factor2 (A <: Adv5) &m :
  islossless A.guess =>
  `|Pr[G_order(A).main() @ &m : res] - 1%r/2%r| =
  2%r * `|Pr[G_two(B2(A)).main() @ &m : res] - 1%r/2%r|.
proof.
move=> Hll.
exact (unobs2_from_equation A &m (original_unobs2 A &m Hll)).
qed.

lemma original_unobs3_factor2 (A <: Adv5) &m :
  islossless A.guess =>
  `|Pr[G_two(A).main() @ &m : res] - 1%r/2%r| =
  2%r * `|Pr[G_ddh(B3(A)).main() @ &m : res] - 1%r/2%r|.
proof.
move=> Hll.
exact (unobs3_from_equation A &m (original_unobs3 A &m Hll)).
qed.

(* Literal main.tex:1335-1337 (b'=1 does not swap; b'=0 swaps).
   This is separate from the sign-clean B2 above. *)
module B2_paper (A : Adv5) : Adv5 = {
  proc guess(X0 X1 Y Z W : group) : bool = {
    var bt, gp;
    bt <$ dbool;
    if (bt) { gp <@ A.guess(X0, X1, Y, Z, W); }
    else    { gp <@ A.guess(X0, X1, Y, W, Z); }
    return (bt <> gp);
  }
}.

lemma b2_paper_flip (A <: Adv5) :
  equiv [B2_paper(A).guess ~ B2(A).guess :
           ={glob A, arg} ==> res{1} = !res{2}].
proof.
proc.
seq 1 1 : (={glob A, X0, X1, Y, Z, W} /\ bt{1} = !bt{2}).
+ by rnd (fun b => !b) (fun b => !b).
if{1}.
+ if{2}.
  + conseq (_: false ==> _)=> // ?? [#] //.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    by skip => />; move=> &2 _ r; case r.
+ if{2}.
  + call (_: ={glob A, arg} ==> ={res}); first by sim.
    by skip => />; move=> &2 _ r; case r.
  + conseq (_: false ==> _)=> // ?? [#] //.
qed.

lemma paper_unobs2_complement (A <: Adv5) &m :
  Pr[G_two(B2_paper(A)).main() @ &m : res] =
  Pr[G_two(B2(A)).main() @ &m : !res].
proof.
byequiv (_: ={glob A} ==> res{1} = !res{2}) => //.
proc.
seq 5 5 : (={glob A, x0, x1, y, z, w} /\ b{1} = b{2}).
+ by sim.
call (b2_paper_flip A).
skip => />.
move=> &2 r; case r; case (b{!2}).
+ by [].
+ by [].
+ by [].
+ by [].
qed.

lemma g_two_b2_ll (A <: Adv5) &m :
  islossless A.guess => Pr[G_two(B2(A)).main() @ &m : true] = 1%r.
proof.
move=> Hll.
byphoare (_: true ==> true) => //.
proc.
inline B2(A).guess.
by islossless.
qed.

(* Corrected signed equation for the literal paper XOR construction. *)
lemma paper_unobs2_equation (A <: Adv5) &m :
  islossless A.guess =>
  Pr[G_two(B2_paper(A)).main() @ &m : res] =
  (1%r/2%r) * (1%r - Pr[G_order(A).main() @ &m : res]) + 1%r/4%r.
proof.
move=> Hll.
rewrite (paper_unobs2_complement A &m).
have Hnot :
  Pr[G_two(B2(A)).main() @ &m : !res] =
  1%r - Pr[G_two(B2(A)).main() @ &m : res].
+ by rewrite Pr[mu_not] (g_two_b2_ll A &m Hll).
rewrite Hnot (original_unobs2 A &m Hll).
by field.
qed.

(* The response absolute-value statement survives with unchanged orientation. *)
lemma paper_unobs2_factor2 (A <: Adv5) &m :
  islossless A.guess =>
  `|Pr[G_order(A).main() @ &m : res] - 1%r/2%r| =
  2%r * `|Pr[G_two(B2_paper(A)).main() @ &m : res] - 1%r/2%r|.
proof.
move=> Hll.
have H := factor2_arith
  (1%r - Pr[G_order(A).main() @ &m : res])
  (Pr[G_two(B2_paper(A)).main() @ &m : res])
  (paper_unobs2_equation A &m Hll).
have Hsign :
  1%r - Pr[G_order(A).main() @ &m : res] - 1%r/2%r =
  -(Pr[G_order(A).main() @ &m : res] - 1%r/2%r) by field.
have Hleft :
  `|1%r - Pr[G_order(A).main() @ &m : res] - 1%r/2%r| =
  `|Pr[G_order(A).main() @ &m : res] - 1%r/2%r| by rewrite Hsign normrN.
rewrite -Hleft.
exact H.
qed.

(* Explicit composition of unobs1, unobs2 and unobs3 for the original games.
   The only interface premise identifies unobs1's abstract inner distribution
   with G_order.  No simulation equation or final advantage identity is
   assumed. *)
lemma b2_lossless (A <: Adv5) :
  islossless A.guess => islossless B2(A).guess.
proof.
move=> Hll.
proc.
by islossless.
qed.

lemma original_unobs_chain (D : bool distr) (p : real) (A <: Adv5) &m :
  0%r <= p <= 1%r =>
  is_lossless D =>
  islossless A.guess =>
  mu D (pred1 true) = Pr[G_order(A).main() @ &m : res] =>
  (`|mu (dlet (dbiased p) (fun e => if e then D else dbool)) (pred1 true)
      - 1%r/2%r| =
   (2%r * p) * `|Pr[G_two(B2(A)).main() @ &m : res] - 1%r/2%r|) /\
  (`|mu (dlet (dbiased p) (fun e => if e then D else dbool)) (pred1 true)
      - 1%r/2%r| =
   (4%r * p) * `|Pr[G_ddh(B3(B2(A))).main() @ &m : res] - 1%r/2%r|).
proof.
move=> Hp HDll Hll HD.
split.
+ rewrite (unobs1 D p Hp HDll) HD (original_unobs2_factor2 A &m Hll).
  by ring.
+ rewrite (unobs1 D p Hp HDll) HD (original_unobs2_factor2 A &m Hll)
          (original_unobs3_factor2 (B2(A)) &m (b2_lossless A Hll)).
  by ring.
qed.
