(* ==================================================================== *)
(*  Threshold.ec -- UPPIT-SSO threshold-soundness ledger               *)
(* ==================================================================== *)
(*                                                                      *)
(*  What this file proves                                               *)
(*  ----------------------                                              *)
(*  The per-ppid account bookkeeping that underlies threshold soundness *)
(*  (main.tex, "Threshold Soundness and Session Binding", ~929-1010;    *)
(*  fig/janik/sessionbindthresholdsound.tex; SPEC.md sections 3.2, 4.3  *)
(*  and 6).  Concretely:                                                 *)
(*                                                                      *)
(*    (I1) counter_is_size : in every reachable state the explicit      *)
(*         IdP counter for a ppid equals the number of active account   *)
(*         pseudonyms stored for that ppid.                             *)
(*                                                                      *)
(*    (I8) counter_le_tau : in every reachable state the counter for    *)
(*         a ppid never exceeds the RP-certified threshold tau.         *)
(*                                                                      *)
(*    delete_decrements : a successful delete lowers the counter by     *)
(*         exactly one (and removes exactly one account entry).         *)
(*                                                                      *)
(*    register_requires_room : a successful register is only possible   *)
(*         when the counter was strictly below tau; it also requires    *)
(*         the ppaid to be fresh.                                       *)
(*                                                                      *)
(*  Model                                                               *)
(*  -----                                                               *)
(*  A state is the total finite-support map                             *)
(*                                                                      *)
(*      ppid -> (int * ppaid list)                                      *)
(*                                                                      *)
(*  where the pair is the explicit counter and the list of active       *)
(*  account pseudonyms.  Reading an absent key yields the default       *)
(*  [(0, [])], so a total map is the same as an association list with   *)
(*  an always-present default bucket.  There are exactly two            *)
(*  state-changing transitions:                                         *)
(*                                                                      *)
(*    register(uid, ppid, ppaid):                                       *)
(*      guard   ctr(ppid) < tau  /\  ppaid \notin accounts(ppid)        *)
(*      effect  ctr(ppid)++ ; accounts(ppid) := ppaid :: accounts       *)
(*                                                                      *)
(*    delete(ppid, ppaid):                                              *)
(*      guard   ppaid \in accounts(ppid)                                *)
(*      effect  ctr(ppid)-- ; accounts(ppid) := rem ppaid accounts      *)
(*                                                                      *)
(*  [rem] removes one occurrence on the left, so the size drops by      *)
(*  exactly one even if the account list were ever to contain           *)
(*  duplicates.  Registration rejects duplicates, so duplicates never   *)
(*  arise anyway; uniqueness of ppaid is *not* assumed here (it is the  *)
(*  external "aid is unique with overwhelming probability" argument of *)
(*  the paper, algebraic/collision reasoning outside this ledger).      *)
(*  When the last account is deleted the bucket becomes [(0, [])],      *)
(*  i.e. the default; see del_last_bucket_empty.                        *)
(*                                                                      *)
(*  Reachability is the reflexive-transitive closure of [step] from     *)
(*  [init], represented by an explicit finite chain of states rather    *)
(*  than a Coq-style inductive predicate: see [chain], [last_state],    *)
(*  [reachable] and [chain_inv].  This is a genuine induction on the    *)
(*  length of the execution; it is a proved induction.                 *)
(*                                                                      *)
(*  What is abstracted (precisely)                                      *)
(*  ------------------------------                                      *)
(*  * uid: the IdP learns uid on the authenticated channel and uses it  *)
(*    only to look up puid and hence ppid.  A ppid already identifies   *)
(*    the (uid, rid) relationship, and the counter is keyed by ppid,    *)
(*    so uid is an inert parameter of register and is omitted from the  *)
(*    transition.  (No lemma here depends on how ppid is derived.)      *)
(*  * The group/algebraic derivation ppid = prid^ku, ppaid = aid^ku and *)
(*    the masked values checked by the RP.  These are the DDH/signature *)
(*    parts proved by the other artifacts; the ledger only needs the    *)
(*    abstract identifiers ppid and ppaid.                              *)
(*  * Signatures, ZK proofs, the deletion MAC and the RP-side commit /  *)
(*    SSO acceptance checks.  No cryptographic assumption is needed for *)
(*    the four properties above.                                        *)
(*  * RP-key grace periods, migrations, pending deletion records and    *)
(*    arbitrary interleavings/message loss.  Only register and delete   *)
(*    are modelled, and each is atomic; the invariant is preserved by   *)
(*    every such step, so any finite interleaving of them is covered by *)
(*    reachable_inv.                                                    *)
(*  * tau is an uninterpreted positive int parameter (the RP-certified  *)
(*    tau_r).  Positivity is never built in: every lemma that needs it  *)
(*    carries [0 < tau] as an explicit hypothesis.                      *)
(*                                                                      *)
(*  Nothing is postulated.  There are no unproved obligations and no     *)
(*  automated-prover calls in this file; every proof is checked by the  *)
(*  EasyCrypt kernel.                                                   *)
(* ==================================================================== *)

require import AllCore List CoreMap SmtMap.

(* ------------------------------------------------------------------ *)
(* Abstract identifiers.  [ppid] is the RP-scoped user pseudonym,      *)
(* [ppaid] the account pseudonym.  Their group structure is irrelevant *)
(* to the counter ledger proved here.                                  *)
(* ------------------------------------------------------------------ *)
type ppid.
type ppaid.

(* Explicit positive threshold parameter (paper's tau_r, certified by  *)
(* the RP).  It is an uninterpreted constant; every lemma that needs   *)
(* positivity carries [0 < tau] as an explicit hypothesis.             *)
op tau : int.

(* ------------------------------------------------------------------ *)
(* Per-ppid account state: a total finite-support map from [ppid] to   *)
(* (counter, list of active account pseudonyms).  A map entry that is  *)
(* absent from any finite representation reads as [(0, [])].           *)
(* ------------------------------------------------------------------ *)
type state = (ppid, int * ppaid list) map.

op init : state = cst (0, []).

op ctr (st : state) (p : ppid) : int = fst (st.[p]).
op accs (st : state) (p : ppid) : ppaid list = snd (st.[p]).

op set_bucket (st : state) (p : ppid) (c : int) (l : ppaid list) : state =
  st.[p <- (c, l)].

(* ------------------------------------------------------------------ *)
(* The two state-changing transitions.                                  *)
(* ------------------------------------------------------------------ *)

(* register(uid, ppid, ppaid): uid is authenticated by the IdP and only *)
(* used to look up [ppid]; the ledger acts on [ppid].  Allowed iff the *)
(* counter is below tau and [ppaid] is not already present.            *)
op can_reg (st : state) (p : ppid) (a : ppaid) : bool =
  ctr st p < tau /\ !(a \in accs st p).

op do_reg (st : state) (p : ppid) (a : ppaid) : state =
  set_bucket st p (ctr st p + 1) (a :: accs st p).

(* delete(ppid, ppaid): allowed iff [ppaid] is present; removes one     *)
(* occurrence and decrements the counter.  When the last account leaves *)
(* the bucket becomes [(0, [])], which is the default of the map.      *)
op can_del (st : state) (p : ppid) (a : ppaid) : bool =
  a \in accs st p.

op do_del (st : state) (p : ppid) (a : ppaid) : state =
  set_bucket st p (ctr st p - 1) (rem a (accs st p)).

(* ------------------------------------------------------------------ *)
(* Small-step relation: exactly the successful register / delete steps. *)
(* ------------------------------------------------------------------ *)
op is_reg (st st' : state) (p : ppid) (a : ppaid) : bool =
  can_reg st p a /\ st' = do_reg st p a.

op is_del (st st' : state) (p : ppid) (a : ppaid) : bool =
  can_del st p a /\ st' = do_del st p a.

op step (st st' : state) : bool =
  (exists (p : ppid) (a : ppaid), is_reg st st' p a) \/
  (exists (p : ppid) (a : ppaid), is_del st st' p a).

(* ------------------------------------------------------------------ *)
(* Invariants (SPEC I1 and I8).                                         *)
(* ------------------------------------------------------------------ *)
pred counter_is_size (st : state) =
  forall (p : ppid), ctr st p = size (accs st p).

pred bounded (st : state) =
  forall (p : ppid), ctr st p <= tau.

pred inv (st : state) =
  counter_is_size st /\ bounded st.

(* ------------------------------------------------------------------ *)
(* Elementary facts about the initial state and bucket updates.         *)
(* ------------------------------------------------------------------ *)
lemma init_ctr (p : ppid) : ctr init p = 0.
proof. by rewrite /ctr /init cstE. qed.

lemma init_accs (p : ppid) : accs init p = [].
proof. by rewrite /accs /init cstE. qed.

lemma set_bucket_ctr (st : state) (p : ppid) (c : int) (l : ppaid list) :
  ctr (set_bucket st p c l) p = c.
proof. by rewrite /ctr /set_bucket get_set_sameE. qed.

lemma set_bucket_accs (st : state) (p : ppid) (c : int) (l : ppaid list) :
  accs (set_bucket st p c l) p = l.
proof. by rewrite /accs /set_bucket get_set_sameE. qed.

lemma set_bucket_ctr_other (st : state) (p q : ppid) (c : int) (l : ppaid list) :
  q <> p => ctr (set_bucket st p c l) q = ctr st q.
proof.
by move=> h; rewrite /ctr /set_bucket get_set_neqE.
qed.

lemma set_bucket_accs_other (st : state) (p q : ppid) (c : int) (l : ppaid list) :
  q <> p => accs (set_bucket st p c l) q = accs st q.
proof.
by move=> h; rewrite /accs /set_bucket get_set_neqE.
qed.

(* ------------------------------------------------------------------ *)
(* Register update lemmas.                                              *)
(* ------------------------------------------------------------------ *)
lemma reg_ctr (st : state) (p : ppid) (a : ppaid) :
  ctr (do_reg st p a) p = ctr st p + 1.
proof. by rewrite /do_reg set_bucket_ctr. qed.

lemma reg_accs (st : state) (p : ppid) (a : ppaid) :
  accs (do_reg st p a) p = a :: accs st p.
proof. by rewrite /do_reg set_bucket_accs. qed.

lemma reg_ctr_other (st : state) (p q : ppid) (a : ppaid) :
  q <> p => ctr (do_reg st p a) q = ctr st q.
proof. by move=> h; rewrite /do_reg set_bucket_ctr_other. qed.

lemma reg_accs_other (st : state) (p q : ppid) (a : ppaid) :
  q <> p => accs (do_reg st p a) q = accs st q.
proof. by move=> h; rewrite /do_reg set_bucket_accs_other. qed.

lemma reg_size (st : state) (p : ppid) (a : ppaid) :
  size (accs (do_reg st p a) p) = size (accs st p) + 1.
proof. by rewrite /do_reg set_bucket_accs /= addzC. qed.

lemma reg_room (st : state) (p : ppid) (a : ppaid) :
  can_reg st p a => ctr st p < tau.
proof. by move=> [h _]. qed.

lemma reg_fresh (st : state) (p : ppid) (a : ppaid) :
  can_reg st p a => !(a \in accs st p).
proof. by move=> [_ h]. qed.

(* ------------------------------------------------------------------ *)
(* Delete update lemmas.                                                *)
(* ------------------------------------------------------------------ *)
lemma del_ctr (st : state) (p : ppid) (a : ppaid) :
  ctr (do_del st p a) p = ctr st p - 1.
proof. by rewrite /do_del set_bucket_ctr. qed.

lemma del_accs (st : state) (p : ppid) (a : ppaid) :
  accs (do_del st p a) p = rem a (accs st p).
proof. by rewrite /do_del set_bucket_accs. qed.

lemma del_ctr_other (st : state) (p q : ppid) (a : ppaid) :
  q <> p => ctr (do_del st p a) q = ctr st q.
proof. by move=> h; rewrite /do_del set_bucket_ctr_other. qed.

lemma del_accs_other (st : state) (p q : ppid) (a : ppaid) :
  q <> p => accs (do_del st p a) q = accs st q.
proof. by move=> h; rewrite /do_del set_bucket_accs_other. qed.

(* [rem] removes exactly one occurrence, hence the size drops by one.  *)
lemma del_size (st : state) (p : ppid) (a : ppaid) :
  can_del st p a => size (accs (do_del st p a) p) = size (accs st p) - 1.
proof.
by move=> h; rewrite /do_del set_bucket_accs; apply size_rem.
qed.

lemma del_present (st : state) (p : ppid) (a : ppaid) :
  can_del st p a => a \in accs st p.
proof. by []. qed.

(* Deleting decrements by one, hence cannot raise the counter. *)
lemma lez_sub1 (x : int) : x - 1 <= x.
proof.
by rewrite -(lez_add2r 1) -addzA (addzC _ 1) subzz addz0 lez_addl lez01.
qed.

(* ------------------------------------------------------------------ *)
(* Invariant preservation.                                              *)
(* ------------------------------------------------------------------ *)
lemma init_inv : 0 < tau => inv init.
proof.
move=> hpos; split.
- by move=> p; rewrite init_ctr init_accs.
- by move=> p; rewrite init_ctr; exact (ltzW 0 tau hpos).
qed.

lemma do_reg_counter_is_size (st : state) (p : ppid) (a : ppaid) :
  counter_is_size st => can_reg st p a => counter_is_size (do_reg st p a).
proof.
move=> hcs hcan q.
case: (q = p) => [-> | hne].
- by rewrite reg_ctr reg_size (hcs p).
- by rewrite reg_ctr_other // reg_accs_other // (hcs q).
qed.

lemma do_reg_bounded (st : state) (p : ppid) (a : ppaid) :
  bounded st => can_reg st p a => bounded (do_reg st p a).
proof.
move=> hb hcan q.
case: (q = p) => [-> | hne].
- rewrite reg_ctr.
  by rewrite -ltzE; exact (reg_room st p a hcan).
- by rewrite reg_ctr_other // hb.
qed.

lemma do_del_counter_is_size (st : state) (p : ppid) (a : ppaid) :
  counter_is_size st => can_del st p a => counter_is_size (do_del st p a).
proof.
move=> hcs hcan q.
case: (q = p) => [-> | hne].
- by rewrite del_ctr (del_size st p a hcan) (hcs p).
- by rewrite del_ctr_other // del_accs_other // (hcs q).
qed.

lemma do_del_bounded (st : state) (p : ppid) (a : ppaid) :
  bounded st => can_del st p a => bounded (do_del st p a).
proof.
move=> hb hcan q.
case: (q = p) => [-> | hne].
- rewrite del_ctr.
  exact (lez_trans (ctr st p) (ctr st p - 1) tau (lez_sub1 (ctr st p)) (hb p)).
- by rewrite del_ctr_other // hb.
qed.

lemma do_reg_inv (st : state) (p : ppid) (a : ppaid) :
  inv st => can_reg st p a => inv (do_reg st p a).
proof.
move=> [hcs hb] hcan; split.
- by apply do_reg_counter_is_size.
- by apply do_reg_bounded.
qed.

lemma do_del_inv (st : state) (p : ppid) (a : ppaid) :
  inv st => can_del st p a => inv (do_del st p a).
proof.
move=> [hcs hb] hcan; split.
- by apply do_del_counter_is_size.
- by apply do_del_bounded.
qed.

(* ------------------------------------------------------------------ *)
(* Transition-level statements of the four required properties.         *)
(* ------------------------------------------------------------------ *)
lemma register_requires_room (st st' : state) (p : ppid) (a : ppaid) :
  is_reg st st' p a => ctr st p < tau.
proof. by move=> [hcan _]; apply (reg_room st p a). qed.

lemma register_requires_fresh (st st' : state) (p : ppid) (a : ppaid) :
  is_reg st st' p a => !(a \in accs st p).
proof. by move=> [hcan _]; apply (reg_fresh st p a). qed.

lemma register_increments (st st' : state) (p : ppid) (a : ppaid) :
  is_reg st st' p a => ctr st' p = ctr st p + 1.
proof. by move=> [_ ->]; apply reg_ctr. qed.

lemma delete_decrements (st st' : state) (p : ppid) (a : ppaid) :
  is_del st st' p a => ctr st' p = ctr st p - 1.
proof. by move=> [_ ->]; apply del_ctr. qed.

lemma delete_removes (st st' : state) (p : ppid) (a : ppaid) :
  is_del st st' p a => accs st' p = rem a (accs st p).
proof. by move=> [_ ->]; apply del_accs. qed.

lemma step_preserves_inv (st st' : state) :
  inv st => step st st' => inv st'.
proof.
move=> hi hs; move: hs hi; rewrite /step.
move=> [[p a [hcan heq]] | [p a [hcan heq]]] hi.
- rewrite heq; exact (do_reg_inv st p a hi hcan).
- rewrite heq; exact (do_del_inv st p a hi hcan).
qed.

lemma step_preserves_counter_is_size (st st' : state) :
  counter_is_size st => step st st' => counter_is_size st'.
proof.
move=> hcs hs; move: hs hcs; rewrite /step.
move=> [[p a [hcan heq]] | [p a [hcan heq]]] hcs.
- rewrite heq; exact (do_reg_counter_is_size st p a hcs hcan).
- rewrite heq; exact (do_del_counter_is_size st p a hcs hcan).
qed.

(* ------------------------------------------------------------------ *)
(* Reachability as the reflexive-transitive closure of [step] from     *)
(* [init], represented by an explicit finite chain of states.          *)
(* ------------------------------------------------------------------ *)
op chain (st0 : state) (l : state list) : bool =
  with l = [] => true
  with l = st :: rest => step st0 st /\ chain st rest.

op last_state (st0 : state) (l : state list) : state =
  with l = [] => st0
  with l = st :: rest => last_state st rest.

op reachable (st : state) : bool =
  exists (l : state list), chain init l /\ last_state init l = st.

lemma chain_inv (l : state list) :
  forall (st0 : state), inv st0 => chain st0 l => inv (last_state st0 l).
proof.
elim: l => [| st rest ih].
- move=> st0 hi _; exact hi.
- move=> st0 hi [hstep hchain].
  apply (ih st).
  + exact (step_preserves_inv st0 st hi hstep).
  + exact hchain.
qed.

lemma reachable_inv (st : state) :
  0 < tau => reachable st => inv st.
proof.
move=> hpos [l [hc he]].
have hi0 : inv init by apply init_inv.
rewrite -he.
apply (chain_inv l init).
- exact hi0.
- exact hc.
qed.

(* ------------------------------------------------------------------ *)
(* Required results.                                                    *)
(* ------------------------------------------------------------------ *)

(* SPEC I1: after every reachable transition, the explicit counter is   *)
(* the number of active account entries for the ppid.                   *)
lemma counter_is_size (st : state) :
  0 < tau => reachable st => forall (p : ppid), ctr st p = size (accs st p).
proof.
move=> hpos hr.
have [hcs _] := reachable_inv st hpos hr.
exact hcs.
qed.

(* SPEC I8: after every reachable transition, the counter respects tau. *)
lemma counter_le_tau (st : state) :
  0 < tau => reachable st => forall (p : ppid), ctr st p <= tau.
proof.
move=> hpos hr.
have [_ hb] := reachable_inv st hpos hr.
exact hb.
qed.

(* A successful delete removes exactly one active entry.                *)
lemma delete_decrements_size (st st' : state) (p : ppid) (a : ppaid) :
  is_del st st' p a =>
  ctr st' p = ctr st p - 1 /\
  size (accs st' p) = size (accs st p) - 1.
proof.
move=> [hcan heq]; split.
- by rewrite heq del_ctr.
- by rewrite heq (del_size st p a hcan).
qed.

(* Deleting the last account leaves the default (0, []) bucket, which is
   the total-map rendering of "the empty bucket is removed".            *)
lemma del_last_bucket_empty (st : state) (p : ppid) (a : ppaid) :
  accs st p = [a] => ctr st p = 1 =>
  ctr (do_del st p a) p = 0 /\ accs (do_del st p a) p = [].
proof.
move=> ha hc; split.
- by rewrite del_ctr hc.
- by rewrite del_accs ha.
qed.

(* The initial state is reachable (empty execution).                    *)
lemma reachable_init : reachable init.
proof. by exists []. qed.
