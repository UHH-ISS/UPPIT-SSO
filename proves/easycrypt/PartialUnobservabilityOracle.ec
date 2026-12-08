(* ===================================================================== *)
(* Bounded PARTUNOBS oracle bookkeeping model.                         *)
(*                                                                       *)
(* This isolates the challenge-relevant JOIN / RInit / RRem control flow *)
(* from the DDH games in PartialUnobservability.ec.  It does not model    *)
(* signatures, ZK proofs, the full HRP/User databases, or the crypto      *)
(* values returned by the underlying RInit oracle.                       *)
(* ===================================================================== *)

require import AllCore List.

type rid.
type tau.
type ctx.
type aid.

(* joined groups; registered honest RP metadata; one-time challenge flag;
   challenge target triple. *)
type state = rid list list * (rid * tau * ctx) list * bool * (rid * rid * aid) option.

op init : state = ([], [], true, None).
op joined (s : state) : rid list list = s.`1.
op registered_data (s : state) : (rid * tau * ctx) list = s.`2.
op challenge_available (s : state) : bool = s.`3.
op challenge_target (s : state) : (rid * rid * aid) option = s.`4.

(* JUpd_HRP is enabled only when the new RP group is disjoint from every
   previously joined group. *)
op disjoint (xs ys : rid list) : bool =
  forall r, r \in xs => !(r \in ys).

op join_enabled (s : state) (new_group : rid list) : bool =
  forall old_group, old_group \in joined s => disjoint new_group old_group.

op join (s : state) (new_group : rid list) : state =
  (new_group :: joined s, registered_data s,
   challenge_available s, challenge_target s).

op join_step (s : state) (new_group : rid list) : state =
  if join_enabled s new_group then join s new_group else s.

(* A challenge RInit is eligible exactly when it has not been used, both
   RPs occur in one previously joined group, each has honest RP data, and
   the selected records agree on tau and context.  `b` only selects which
   RP is passed to the underlying ordinary RInit oracle. *)
op same_joined_group (s : state) (r0 r1 : rid) : bool =
  exists group, group \in joined s /\ r0 \in group /\ r1 \in group.

op challenge_enabled (s : state) (r0 r1 : rid)
   (data0 data1 : rid * tau * ctx) : bool =
  challenge_available s /\ same_joined_group s r0 r1 /\
  data0 \in registered_data s /\ data1 \in registered_data s /\
  data0.`1 = r0 /\ data1.`1 = r1 /\ data0.`2 = data1.`2 /\ data0.`3 = data1.`3.

op challenge_init (s : state) (r0 r1 : rid) (a : aid) : state =
  (joined s, registered_data s, false, Some (r0,r1,a)).

op challenge_step (s : state) (r0 r1 : rid) (a : aid)
   (data0 data1 : rid * tau * ctx) : state =
  if challenge_enabled s r0 r1 data0 data1
  then challenge_init s r0 r1 a else s.

op selected_rp (b : bool) (r0 r1 : rid) : rid = if b then r1 else r0.
op challenge_view (b : bool) (data0 data1 : rid * tau * ctx) : tau * ctx =
  if b then (data1.`2,data1.`3) else (data0.`2,data0.`3).

(* The paper's wrapper routes ordinary RInit through the hidden RP
   permutation.  We state it as an explicit mapping. *)
op mapped_rp (pi : rid -> rid) (r : rid) : rid = pi r.

(* RRem removes registered temporary accounts except the challenge aid.
   At this abstraction level the retained set is represented by filtering
   the candidate aid list to the distinguished challenge aid. *)
op rem_filter (xs : aid list) (challenge_aid : aid) : aid list =
  filter (fun a => a = challenge_aid) xs.

(* RP-side RRem routing from the paper. In the direct mode, deleting either
   challenge RP also processes its paired RP; otherwise only the requested
   RP is processed. In the permuted mode, routing goes through pi(rid). *)
op rrem_targets (s : state) (rid : rid) (mode : bool)
   (pi : rid -> rid) : rid list =
  if mode then
    if challenge_target s = None then [rid]
    else if rid = (oget (challenge_target s)).`1 \/
            rid = (oget (challenge_target s)).`2
         then [(oget (challenge_target s)).`1;
               (oget (challenge_target s)).`2]
         else [rid]
  else [pi rid].

lemma join_records_group (s : state) (g : rid list) :
  joined (join s g) = g :: joined s.
proof. by rewrite /join /joined. qed.

lemma join_does_not_change_challenge_flag (s : state) (g : rid list) :
  challenge_available (join s g) = challenge_available s.
proof. by rewrite /join /challenge_available. qed.

lemma enabled_join_is_disjoint_from_old_groups
  (s : state) (g : rid list) :
  join_enabled s g =>
  forall old_group, old_group \in joined s => disjoint g old_group.
proof. by rewrite /join_enabled. qed.

lemma enabled_join_step_records_group (s : state) (g : rid list) :
  join_enabled s g => joined (join_step s g) = g :: joined s.
proof. by move=> H; rewrite /join_step H /join /joined. qed.

lemma challenge_requires_available (s : state) (r0 r1 : rid)
   (data0 data1 : rid * tau * ctx) :
  challenge_enabled s r0 r1 data0 data1 => challenge_available s.
proof.
move=> H; rewrite /challenge_enabled in H.
by case: H.
qed.

lemma challenge_consumes_onetime_flag (s : state) (r0 r1 : rid) (a : aid) :
  challenge_available (challenge_init s r0 r1 a) = false.
proof. by rewrite /challenge_init /challenge_available. qed.

lemma challenge_records_pair_and_aid (s : state) (r0 r1 : rid) (a : aid) :
  challenge_target (challenge_init s r0 r1 a) = Some (r0,r1,a).
proof. by rewrite /challenge_init /challenge_target. qed.

lemma enabled_challenge_step_consumes_flag (s : state) (r0 r1 : rid)
   (a : aid) (data0 data1 : rid * tau * ctx) :
  challenge_enabled s r0 r1 data0 data1 =>
  challenge_available (challenge_step s r0 r1 a data0 data1) = false.
proof. by move=> H; rewrite /challenge_step H /challenge_init /challenge_available. qed.

lemma enabled_challenge_step_records_target (s : state) (r0 r1 : rid)
   (a : aid) (data0 data1 : rid * tau * ctx) :
  challenge_enabled s r0 r1 data0 data1 =>
  challenge_target (challenge_step s r0 r1 a data0 data1) = Some (r0,r1,a).
proof. by move=> H; rewrite /challenge_step H /challenge_init /challenge_target. qed.

lemma enabled_challenge_step_rejects_replay (s : state) (r0 r1 : rid)
   (a : aid) (data0 data1 : rid * tau * ctx) :
  challenge_enabled s r0 r1 data0 data1 =>
  challenge_enabled (challenge_step s r0 r1 a data0 data1)
    r0 r1 data0 data1 = false.
proof.
move=> H.
rewrite /challenge_step H /challenge_init /challenge_enabled
  /challenge_available.
by [].
qed.

lemma equal_challenge_metadata_hides_bit
  (b : bool) (r0 r1 : rid) (t : tau) (c : ctx) :
  challenge_view b (r0,t,c) (r1,t,c) = (t,c).
proof. by case: b. qed.

lemma eligible_challenge_metadata_view_is_bit_independent
   (s : state) (r0 r1 : rid) (data0 data1 : rid * tau * ctx) :
  challenge_enabled s r0 r1 data0 data1 =>
  challenge_view false data0 data1 = challenge_view true data0 data1.
proof.
move=> H.
rewrite /challenge_enabled in H.
rewrite /challenge_view.
case: H => _ [_ [_ [_ [_ [_ [Htau Hctx]]]]]].
by rewrite Htau Hctx.
qed.

lemma selected_rp_is_one_of_pair (b : bool) (r0 r1 : rid) :
  selected_rp b r0 r1 = r0 \/ selected_rp b r0 r1 = r1.
proof. by case: b. qed.

lemma rem_filter_preserves_challenge (xs : aid list) (a : aid) :
  a \in xs => a \in rem_filter xs a.
proof.
move=> Hmem.
rewrite /rem_filter.
by apply mem_filter; rewrite Hmem.
qed.

lemma rem_filter_drops_other_accounts (xs : aid list) (a x : aid) :
  x \in rem_filter xs a => x = a.
proof.
rewrite /rem_filter.
by move=> /mem_filter [] ->.
qed.

lemma rrem_permuted_mode_uses_pi (s : state) (r : rid)
   (pi : rid -> rid) :
  rrem_targets s r false pi = [pi r].
proof. by rewrite /rrem_targets. qed.

lemma rrem_direct_mode_processes_both_challenge_rps
   (s : state) (r0 r1 r : rid) (a : aid) (pi : rid -> rid) :
  challenge_target s = Some (r0,r1,a) =>
  (r = r0 \/ r = r1) =>
  rrem_targets s r true pi = [r0;r1].
proof.
move=> Htarget Hr.
rewrite /rrem_targets Htarget.
case: Hr => Hr; by rewrite Hr ?orbT ?orbF ?eqxx.
qed.
