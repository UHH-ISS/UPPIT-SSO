(* ==================================================================== *)
(*  DDH.ec -- DDH-based core of UPPIT-SSO, machine-checked in EasyCrypt  *)
(*                                                                      *)
(*  Corrections to the paper (main.tex, comment block around the DDH     *)
(*  figure, lines ~944-975) recorded here:                              *)
(*                                                                      *)
(*  1. The paper's Exp^DDH_UPPIT is:                                    *)
(*         b <$ {0,1}; x0,x1,y <$ Z_p;                                  *)
(*         b* <@ A(g^{x_b}, g^y, g^{x0*y}); return b*=b.                *)
(*     Its b=1 branch hands A the triple (g^{x1}, g^y, g^{x0*y}).  Over  *)
(*     the paper's Z_p^* this is a uniformly random triple, because     *)
(*     x0*y is uniform in Z_p^*.  Hence the paper's *equality*          *)
(*     Pr[UPPIT] = Pr[Exp^DDH_orig] is correct in that idealisation.    *)
(*     With the library's dt = dunifin over all of ZMod order (which    *)
(*     includes 0), the third coordinate is g^{x0*0}=1 when y=0, so the *)
(*     distribution differs from g^z at the identity.  The paper's      *)
(*     equality is therefore not literal for this library's dt; the     *)
(*     exact statement we prove on the right is the factor relation     *)
(*     with the branch game W(true)/W(false) (see factor2_signed).      *)
(*                                                                      *)
(*  2. The B-reduction of the task statement does not give the          *)
(*     factor-2 identity                                                *)
(*        |Pr[UPPIT]-1/2| = 2*|Pr[DDH0(B)]-Pr[DDH1(B)]|.                *)
(*     For the explicit B below one has, exactly and unconditionally,   *)
(*        Pr[UPPIT] = Pr[DDH0(B)]        (uppit_eq_DDH0_B),             *)
(*     and under the additional -- true -- fact Pr[DDH1(B)] = 1/2 the   *)
(*     identity holds with factor 1, not 2:                             *)
(*        |Pr[UPPIT]-1/2| = |Pr[DDH0(B)]-Pr[DDH1(B)]|.                  *)
(*     The correct factor-2 relation is between Pr[UPPIT] and the two   *)
(*     *branch* games W(true), W(false), which is what factor2_signed   *)
(*     proves via the standard fair-coin lemma Sample_bool_lossless.    *)
(*     In particular, a literal statement with factor 2 and the RHS     *)
(*     |Pr[DDH0(B)]-Pr[DDH1(B)]| would force Pr[UPPIT]=1/2 for every    *)
(*     A, which is false for any non-trivial DDH distinguisher.         *)
(* ==================================================================== *)

require import AllCore Distr DBool StdOrder.
import RealOrder.
require (*--*) DiffieHellman.
require import SampleBool.

clone DiffieHellman as DH.
import DH.DDH DH.G DH.GP DH.FD DH.GP.ZModE.

(* ==================================================================== *)
(* Uniformity of a nonzero multiple of a uniform exponent.              *)
(* ==================================================================== *)

lemma dmap_dt_mul (t : exp) : t <> zero => dmap dt (fun x => x * t) = dt.
proof.
move=> tnz.
apply (dmap_bij dt dt (fun x => x * t) (fun y => y * inv t)).
+ by move=> x _; apply supp.
+ by move=> y _; rewrite !dt1E.
+ move=> a _; change ((a * t) * inv t = a); by algebra.
+ move=> b _; change ((b * inv t) * t = b); by algebra.
qed.

lemma dmap_dt_mul_g (t : exp) : t <> zero =>
  dmap dt (fun x => g ^ (x * t)) = dmap dt (fun x => g ^ x).
proof.
move=> tnz.
have H := dmap_comp (fun x : exp => x * t) (fun e : exp => g ^ e) dt.
rewrite -H.
by rewrite dmap_dt_mul.
qed.

(* ==================================================================== *)
(* Games                                                                *)
(* ==================================================================== *)

module type Adv = {
  proc guess(gx gy gz : group) : bool
}.

module DDH0 (A : Adv) = {
  proc main() : bool = {
    var x, y, b;
    x <$ dt;
    y <$ dt;
    b <@ A.guess(g ^ x, g ^ y, g ^ (x * y));
    return b;
  }
}.

module DDH1 (A : Adv) = {
  proc main() : bool = {
    var x, y, z, b;
    x <$ dt;
    y <$ dt;
    z <$ dt;
    b <@ A.guess(g ^ x, g ^ y, g ^ z);
    return b;
  }
}.

(* -------------------------------------------------------------------- *)
(* The paper's UPPIT variant, in the form used for the B reduction.     *)
(* The deterministic abbreviations gx,gy,gz merely expose the reduction *)
(* and do not change the game; the sampling order of the independent    *)
(* variables x,y,b,x1 is a permutation of the paper's b,x0,x1,y.        *)
(* -------------------------------------------------------------------- *)

module UPPIT_ALG (A : Adv) = {
  proc main() : bool = {
    var b, x, x1, y, bst, gx, gy, gz;
    x <$ dt;
    y <$ dt;
    gx <- g ^ x;
    gy <- g ^ y;
    gz <- g ^ (x * y);
    b <$ dbool;
    x1 <$ dt;
    bst <@ A.guess(if b then g ^ x1 else gx, gy, gz);
    return bst = b;
  }
}.

module B (A : Adv) = {
  proc guess(gx gy gz : group) : bool = {
    var b, x1, bst;
    b <$ dbool;
    x1 <$ dt;
    bst <@ A.guess(if b then g ^ x1 else gx, gy, gz);
    return bst = b;
  }
}.

(* Pr[UPPIT_ALG(A)] = Pr[DDH0(B(A))]. *)
lemma uppit_eq_DDH0_B (A <: Adv) &m :
  Pr[UPPIT_ALG(A).main() @ &m : res] = Pr[DDH0(B(A)).main() @ &m : res].
proof.
byequiv (_: ={glob A} ==> ={res}) => //.
proc; inline B(A).guess.
wp.
sim.
qed.

(* -------------------------------------------------------------------- *)
(* The UPPIT branch game, in the exact form of the paper's challenge    *)
(* mask: b selects which of x0,x1 is used, and the third coordinate is  *)
(* g^{x0*y}.  `W.work b` is the branch with the challenge bit fixed.    *)
(* -------------------------------------------------------------------- *)

module W (A : Adv) = {
  proc work(b : bool) : bool = {
    var x0, x1, y, bst;
    x0 <$ dt;
    x1 <$ dt;
    y <$ dt;
    bst <@ A.guess(if b then g ^ x1 else g ^ x0, g ^ y, g ^ (x0 * y));
    return bst;
  }
}.

(* The paper's game is exactly `Rand(W)` from SampleBool: sample b, run  *)
(* the corresponding branch, and accept iff the branch guess equals b.  *)
(* The wrapper below returns that boolean; its probability is the same  *)
(* as the event `fst res = snd res` of Rand(W).                         *)
module UPPIT_DDH (A : Adv) = {
  proc main() : bool = {
    var p;
    p <@ MB.M.Rand(W(A)).main();
    return p.`1 = p.`2;
  }
}.

lemma uppit_eq_Rand (A <: Adv) &m :
  Pr[UPPIT_DDH(A).main() @ &m : res] =
  Pr[MB.M.Rand(W(A)).main() @ &m : res.`1 = res.`2].
proof.
byequiv (_: ={glob A} ==> res{1} = (res{2}.`1 = res{2}.`2)) => //.
proc.
inline MB.M.Rand(W(A)).main.
wp.
simplify.
sim.
qed.

lemma wdt : weight dt = 1%r.
proof. by apply dt_ll. qed.

lemma work_ll (A <: Adv) : islossless A.guess => islossless W(A).work.
proof.
move=> H; proc; call H; rnd; rnd; rnd; skip => />; rewrite wdt; trivial.
qed.

(* -------------------------------------------------------------------- *)
(* Fair-coin / factor-2 relation.                                       *)
(*                                                                      *)
(* `Sample_bool_lossless` gives                                    *)
(*   Pr[Rand(W): fst res = snd res] - 1/2                               *)
(*     = 1/2 * (Pr[W(true):res] - Pr[W(false):res]).                    *)
(* Multiplying by 2 and passing to absolute values yields the paper's   *)
(* factor-2 advantage relation with the two branch games.  The signed    *)
(* form below is what is actually proved; it implies the absolute-value  *)
(* form.                                                                *)
(* -------------------------------------------------------------------- *)

lemma factor2_signed (A <: Adv) &m :
  islossless A.guess =>
  Pr[W(A).work(true) @ &m : res] - Pr[W(A).work(false) @ &m : res] =
  2%r * (Pr[MB.M.Rand(W(A)).main() @ &m : res.`1 = res.`2] - 1%r/2%r).
proof.
move=> Hll.
have Hl : Pr[W(A).work(false) @ &m : true] = 1%r.
  by byphoare (work_ll A Hll).
have Hsb := Sample_bool_lossless (W(A)) &m Hl.
by rewrite Hsb; field.
qed.

(* The same statement with the paper's `UPPIT_DDH` name. *)
lemma factor2_signed_uppit (A <: Adv) &m :
  islossless A.guess =>
  Pr[W(A).work(true) @ &m : res] - Pr[W(A).work(false) @ &m : res] =
  2%r * (Pr[UPPIT_DDH(A).main() @ &m : res] - 1%r/2%r).
proof.
move=> Hll.
rewrite (uppit_eq_Rand A &m).
by apply (factor2_signed A &m Hll).
qed.

(* -------------------------------------------------------------------- *)
(* The B-reduction gives factor 1, not factor 2.  This lemma records    *)
(* the exact statement once the (true) fair-coin fact for DDH1(B) is    *)
(* supplied.  Without it, UPPIT_ALG and DDH1(B) are different games:    *)
(* DDH1(B) still contains the b=1 branch's call to A, so its value is   *)
(* not syntactically 1/2.                                               *)
(* -------------------------------------------------------------------- *)

lemma uppit_B_factor1 (A <: Adv) &m :
  Pr[DDH1(B(A)).main() @ &m : res] = 1%r/2%r =>
  `|Pr[UPPIT_ALG(A).main() @ &m : res] - 1%r/2%r| =
  `|Pr[DDH0(B(A)).main() @ &m : res] - Pr[DDH1(B(A)).main() @ &m : res]|.
proof.
move=> H1.
rewrite (uppit_eq_DDH0_B A &m) H1.
by [].
qed.
