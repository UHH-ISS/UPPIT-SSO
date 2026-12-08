(* ==================================================================== *)
(*  Unlinkability.ec -- masking core of Exp^UNLINK (UPPIT-SSO)          *)
(*                                                                      *)
(*  Model: users 0 and 1 have nonzero secrets ku0, ku1.  The IdP picks    *)
(*  a fresh mask theta <$ dt and publishes                            *)
(*     (g^{ku_b theta}, prid^{ku_b theta}, aid^{ku_b theta},             *)
(*      sid^{ku_b theta}).                                              *)
(*                                                                      *)
(*  What is abstracted away: the oracle bookkeeping of the paper's      *)
(*  Exp^UNLINK (regposs, ChallAccs, UnfinChallAccs, RRem, the counter   *)
(*  and threshold assertions).  Those items decide *which* calls are    *)
(*  allowed and whether the experiment aborts; they never enter the     *)
(*  masked tuple that the RP receives.  Once the experiment is known    *)
(*  not to abort, the RP's view is the tuple above with a fresh theta,  *)
(*  and the proof below is exactly the argument that this view is       *)
(*  independent of b.  We make that independence explicit as the        *)
(*  hypothesis-free lemmas chal_same_distr / unlink_half /              *)
(*  unlink_reduction and state the composition at the end.              *)
(* ==================================================================== *)

require import AllCore Distr DBool StdOrder.
import RealOrder.
require (*--*) DiffieHellman.
require import SampleBool.

clone DiffieHellman as DH.
import DH.DDH DH.G DH.GP DH.FD DH.GP.ZModE.

lemma dmap_dt_mul (t : exp) : t <> zero => dmap dt (fun x => x * t) = dt.
proof.
move=> tnz.
apply (dmap_bij dt dt (fun x => x * t) (fun y => y * inv t)).
+ by move=> x _; apply supp.
+ by move=> y _; rewrite !dt1E.
+ move=> a _; change ((a * t) * inv t = a); by algebra.
+ move=> b _; change ((b * inv t) * t = b); by algebra.
qed.

lemma dmap_dt_mul_l (t : exp) : t <> zero => dmap dt (fun x => t * x) = dt.
proof.
move=> tnz.
have ->: (fun x : exp => t * x) = (fun x : exp => x * t) by apply/fun_ext => x; algebra.
by apply dmap_dt_mul.
qed.

lemma wdt : weight dt = 1%r.
proof. by apply dt_ll. qed.


(* Public per-RP / per-account group elements. *)
op prid : group.
op aid  : group.
op sid  : group.

(* Nonzero user secrets. *)
op ku0 : exp.
op ku1 : exp.
axiom ku0_nz : ku0 <> zero.
axiom ku1_nz : ku1 <> zero.

op ku (b : bool) : exp = if b then ku1 else ku0.

lemma ku_nz (b : bool) : ku b <> zero.
proof.
rewrite /ku.
case b => _.
+ exact ku1_nz.
+ exact ku0_nz.
qed.

(* The masked tuple published by the IdP for challenge bit b and mask th. *)
op chal (b : bool) (th : exp) : group * group * group * group =
  (g ^ (ku b * th), prid ^ (ku b * th), aid ^ (ku b * th), sid ^ (ku b * th)).

(* ==================================================================== *)
(* 1. Same distribution for both challenge bits.                        *)
(* ==================================================================== *)

lemma chal_same_distr :
  dmap dt (fun th => chal false th) = dmap dt (fun th => chal true th).
proof.
have H0 : ku false <> zero by apply ku_nz.
have H1 : ku true  <> zero by apply ku_nz.
have E0 :
  dmap dt (fun th => chal false th) =
  dmap dt (fun e => (g ^ e, prid ^ e, aid ^ e, sid ^ e)).
+ have C := dmap_comp (fun th : exp => ku false * th)
                      (fun e : exp => (g ^ e, prid ^ e, aid ^ e, sid ^ e)) dt.
  rewrite -C.
  by rewrite (dmap_dt_mul_l _ H0).
have E1 :
  dmap dt (fun th => chal true th) =
  dmap dt (fun e => (g ^ e, prid ^ e, aid ^ e, sid ^ e)).
+ have C := dmap_comp (fun th : exp => ku true * th)
                      (fun e : exp => (g ^ e, prid ^ e, aid ^ e, sid ^ e)) dt.
  rewrite -C.
  by rewrite (dmap_dt_mul_l _ H1).
by rewrite E0 E1.
qed.

(* ==================================================================== *)
(* 2. Reduction: the IdP's masked triple has the same distribution as  *)
(*    the rebuilt triple with r = ku * theta.                           *)
(* ==================================================================== *)

op puid  : group = g ^ ku0.
op ppid  : group = prid ^ ku0.
op ppaid : group = aid ^ ku0.

lemma unlink_reduction :
  dmap dt (fun th => (puid ^ th, ppid ^ th, ppaid ^ th)) =
  dmap dt (fun th => (g ^ (ku0 * th), prid ^ (ku0 * th), aid ^ (ku0 * th))).
proof.
have Hfun :
  (fun th : exp => (puid ^ th, ppid ^ th, ppaid ^ th)) =
  (fun th : exp => (g ^ (ku0 * th), prid ^ (ku0 * th), aid ^ (ku0 * th))).
+ apply fun_ext => th.
  rewrite /puid /ppid /ppaid.
  by rewrite -expM -expM -expM.
by rewrite Hfun.
qed.

(* ==================================================================== *)
(* 3. A distinguisher that sees only the tuple wins with probability    *)
(*    1/2.  We model it as a deterministic function `adv`; randomness  *)
(*    internal to a distinguisher is independent of the challenge bit   *)
(*    and can be absorbed into `adv` without changing the argument.     *)
(* ==================================================================== *)

op adv : group * group * group * group -> bool.

module ChalGame = {
  proc work(b : bool) : bool = {
    var t;
    t <$ dmap dt (chal false);
    return adv t;
  }
}.

module ChalReal = {
  proc work(b : bool) : bool = {
    var t;
    t <$ dmap dt (chal b);
    return adv t;
  }
}.

(* The real, b-dependent challenge distribution is this same distribution:
   this is precisely chal_same_distr. *)
lemma chal_b_eq_fixed (b : bool) :
  dmap dt (chal b) = dmap dt (chal false).
proof. by case b; [rewrite chal_same_distr | ]. qed.

(* The real, b-dependent worker has the same probability as the fixed one. *)
lemma chal_real_eq_fixed (b : bool) &m :
  Pr[ChalReal.work(b) @ &m : res] = Pr[ChalGame.work(b) @ &m : res].
proof.
byequiv (_: ={b} ==> ={res}) => //.
proc; rnd; skip => />.
move=> &2.
rewrite (chal_b_eq_fixed b{!2}).
split; [trivial | move=> _; trivial].
qed.

(* Both branches have the same output distribution, by chal_same_distr. *)
lemma chal_game_eq &m :
  Pr[ChalGame.work(true) @ &m : res] = Pr[ChalGame.work(false) @ &m : res].
proof.
byequiv (_: true ==> ={res}) => //.
proc; sim.
qed.

lemma unlink_half &m :
  Pr[MB.M.Rand(ChalGame).main() @ &m : res.`1 = res.`2] = 1%r/2%r.
proof.
have Hll : Pr[ChalGame.work(false) @ &m : true] = 1%r.
  byphoare (_: true ==> true) => //.
  proc.
  rnd.
  skip => />.
  by rewrite weight_dmap wdt.
have Hsb := Sample_bool_lossless (ChalGame) &m Hll.
have Heq : Pr[ChalGame.work(true) @ &m : res] = Pr[ChalGame.work(false) @ &m : res].
  by apply chal_game_eq.
have Hsub : Pr[MB.M.Rand(ChalGame).main() @ &m : res.`1 = res.`2] - 1%r/2%r = 0%r.
  by rewrite Hsb Heq; field.
by apply RField.subr_eq0; exact Hsub.
qed.

lemma chal_real_ll &m :
  Pr[ChalReal.work(false) @ &m : true] = 1%r.
proof.
byphoare (_: true ==> true) => //.
proc; rnd; skip => />.
move=> &hr.
by rewrite weight_dmap wdt.
qed.

lemma chal_real_eq &m :
  Pr[ChalReal.work(true) @ &m : res] = Pr[ChalReal.work(false) @ &m : res].
proof.
rewrite (chal_real_eq_fixed true &m) (chal_real_eq_fixed false &m).
by apply chal_game_eq.
qed.

(* ==================================================================== *)
(* 4. Composition: the real experiment samples chal b with b it chose. *)
(*    chal_real_eq_fixed / chal_b_eq_fixed transfer the fixed-game      *)
(*    result to this b-dependent game; the final theorem is the formal  *)
(*    counterpart of Pr[Exp^UNLINK] = 1/2 for this abstraction.         *)
(* ==================================================================== *)

lemma unlink_half_real &m :
  Pr[MB.M.Rand(ChalReal).main() @ &m : res.`1 = res.`2] = 1%r/2%r.
proof.
have Hll := chal_real_ll &m.
have Hsb := Sample_bool_lossless (ChalReal) &m Hll.
have Heq := chal_real_eq &m.
have Hsub :
  Pr[MB.M.Rand(ChalReal).main() @ &m : res.`1 = res.`2] - 1%r/2%r = 0%r.
  by rewrite Hsb Heq; field.
by apply RField.subr_eq0; exact Hsub.
qed.

lemma unlink_theorem &m :
  Pr[MB.M.Rand(ChalReal).main() @ &m : res.`1 = res.`2] = 1%r/2%r.
proof. by apply unlink_half_real. qed.

(* Equal challenge distributions remain equal after any deterministic
   postprocessing, including an observer with fixed side information. *)
lemma unlink_postprocessing (observe : group * group * group * group -> bool) :
  dmap dt (fun th => observe (chal true th)) =
  dmap dt (fun th => observe (chal false th)).
proof.
have Htrue := dmap_comp (fun th : exp => chal true th) observe dt.
have Hfalse := dmap_comp (fun th : exp => chal false th) observe dt.
by rewrite -Htrue -Hfalse chal_same_distr.
qed.
