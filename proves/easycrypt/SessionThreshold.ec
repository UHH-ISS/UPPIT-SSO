(* Application-layer acceptance under the paper's instance/step binding.
   A common snapshot represents one user and one RP and its key versions. *)
require import AllCore List Distr.
require (*--*) DiffieHellman Threshold.

clone DiffieHellman as DH.
import DH.DDH DH.G DH.GP DH.FD DH.GP.ZModE.
clone Threshold as L with type ppid <- group, type ppaid <- group.

lemma cancel_mask (x y : group) (t : exp) :
  t <> zero => x ^ t = y ^ t => x = y.
proof.
move=> nz eqxy.
have cancel : forall (v : group), (v ^ t) ^ (inv t) = v.
+ move=> v; rewrite -expM; have -> : t * inv t = one by algebra.
  exact (exp1 v).
by rewrite -(cancel x) -(cancel y) eqxy.
qed.

lemma swap_exponents (x : group) (a b : exp) :
  (x ^ a) ^ b = (x ^ b) ^ a.
proof. rewrite -!expM; congr; algebra. qed.

type payload = group * group * group * group.
op mask (u p a s : group) (t : exp) : payload =
  (u ^ t, p ^ t, a ^ t, s ^ t).

op rp_checks (m : payload) (kr ka xi : exp) =
  m.`2 = m.`1 ^ kr /\ m.`3 = m.`2 ^ ka /\ m.`4 = m.`3 ^ xi.

lemma verified_request (ku kr ka xi t : exp) (p a s : group) :
  t <> zero => rp_checks (mask (g ^ ku) p a s t) kr ka xi =>
  p = (g ^ kr) ^ ku /\ a = ((g ^ kr) ^ ka) ^ ku /\
  s = (((g ^ kr) ^ ka) ^ xi) ^ ku.
proof.
rewrite /rp_checks /mask /= => nz [hp [ha hs]].
have P : p = (g ^ ku) ^ kr by apply (cancel_mask _ _ t nz); rewrite (swap_exponents _ kr t).
have A : a = p ^ ka by apply (cancel_mask _ _ t nz); rewrite (swap_exponents _ ka t).
have S : s = a ^ xi by apply (cancel_mask _ _ t nz); rewrite (swap_exponents _ xi t).
by rewrite S A P (swap_exponents g ku kr) (swap_exponents (g ^ kr) ku ka)
  (swap_exponents ((g ^ kr) ^ ka) ku xi).
qed.

(* Instance identifiers are delivery metadata; they do not enter mask/sign.
   Membership in the pre-delivery log denotes a previously accepted step. *)
type instance_id.
type phase = [ IdPRequest | RPResponse ].
type deliveries = (instance_id * phase) list.
op receive (log : deliveries) (current origin : instance_id) (step : phase) =
  if current = origin /\ !((current,step) \in log)
  then Some ((current,step) :: log) else None.

lemma received_fresh log current origin step log' :
  receive log current origin step = Some log' =>
  current = origin /\ !((current,step) \in log) /\ (current,step) \in log'.
proof. rewrite /receive; case: (current = origin /\ !((current,step) \in log)) => //=; smt(mem_head). qed.

lemma sessionbind_accepted pre3 pre5 n n3 n5 post3 post5 (ku kr ka xi t : exp) p a s :
  receive pre3 n n3 IdPRequest = Some post3 =>
  receive pre5 n n5 RPResponse = Some post5 =>
  t <> zero => rp_checks (mask (g ^ ku) p a s t) kr ka xi =>
  !( (n3,IdPRequest) \in pre3 \/ (n5,RPResponse) \in pre5 ) /\
  n3 = n /\ n5 = n /\ p = (g ^ kr) ^ ku /\
  a = ((g ^ kr) ^ ka) ^ ku /\ s = (((g ^ kr) ^ ka) ^ xi) ^ ku.
proof.
move=> r3 r5 nz ok.
have [e3 [f3 _]] := received_fresh _ _ _ _ _ r3.
have [e5 [f5 _]] := received_fresh _ _ _ _ _ r5.
have raw := verified_request _ _ _ _ _ _ _ _ nz ok.
by rewrite -e3 -e5 raw f3 f5.
qed.

(* One snapshot of all related RP versions for a fixed authenticated uid/rid.
   Each ppid occurs once; empty old or prospective versions contribute zero. *)
op total (st : L.state) (ps : group list) : int =
  with ps = [] => 0
  with ps = p :: rest => L.ctr st p + total st rest.

op entries (st : L.state) (ps : group list) : group list =
  with ps = [] => []
  with ps = p :: rest => L.accs st p ++ entries st rest.

lemma empty_total ps : total L.init ps = 0.
proof. elim: ps => //= p ps ih; by rewrite L.init_ctr ih. qed.

lemma total_change (s s' : L.state) (p : group) (d : int) ps :
  uniq ps => L.ctr s' p = L.ctr s p + d =>
  (forall q, q <> p => L.ctr s' q = L.ctr s q) =>
  total s' ps = total s ps + (if p \in ps then d else 0).
proof.
move=> uq here elsewhere; elim: ps uq => //= q ps ih [fresh uq].
have h := ih uq; case: (p = q) => [same | ne].
+ move: fresh; rewrite -same => np.
  by rewrite here h np /=; ring.
+ have nq : q <> p by rewrite eq_sym.
  by rewrite (elsewhere q nq) h /=; ring.
qed.

lemma total_reg s p a ps : uniq ps => p \in ps =>
  total (L.do_reg s p a) ps = total s ps + 1.
proof.
move=> uq memp; have h := total_change s (L.do_reg s p a) p 1 ps uq
  (L.reg_ctr s p a) _; first by move=> q ne; apply L.reg_ctr_other.
by rewrite memp in h.
qed.

lemma total_del s p a ps : uniq ps => p \in ps =>
  total (L.do_del s p a) ps = total s ps - 1.
proof.
move=> uq memp; have h := total_change s (L.do_del s p a) p (-1) ps uq
  (L.del_ctr s p a) _; first by move=> q ne; apply L.del_ctr_other.
by rewrite memp in h.
qed.

(* Successful projected operations. Failed and unrelated actions may stutter.
   A move can change both the relationship and account pseudonym. *)
op component_step ps (s s' : L.state) =
  s' = s \/
  (exists p a, p \in ps /\ total s ps < L.tau /\ L.is_reg s s' p a) \/
  (exists p a, p \in ps /\ L.is_del s s' p a) \/
  (exists p a q b mid, p \in ps /\ q \in ps /\
    L.is_del s mid p a /\ L.is_reg mid s' q b).

op history ps (s : L.state) (states : L.state list) : bool =
  with states = [] => true
  with states = st :: rest => component_step ps s st /\ history ps st rest.

lemma component_preserved ps s s' : uniq ps =>
  L.inv s => total s ps <= L.tau => component_step ps s s' =>
  L.inv s' /\ total s' ps <= L.tau.
proof.
move=> uq inv cap [-> // | [[p a [hp [room reg]]] | [[p a [hp del]] | [p a q b mid [hp [hq [del reg]]]]]]].
+ have hi := L.step_preserves_inv s s' inv _; first by left; exists p a.
  split; first exact hi.
  have [_ ->] := reg; by rewrite (total_reg _ _ _ _ uq hp) -ltzE.
+ have hi := L.step_preserves_inv s s' inv _; first by right; exists p a.
  split; first exact hi.
  have [_ ->] := del; rewrite (total_del _ _ _ _ uq hp).
  exact (lez_trans _ _ _ (L.lez_sub1 _) cap).
+ have hm := L.step_preserves_inv s mid inv _; first by right; exists p a.
  have hi := L.step_preserves_inv mid s' hm _; first by left; exists q b.
  split; first exact hi.
  have [_ ->] := reg; rewrite (total_reg _ _ _ _ uq hq).
  have [_ ->] := del; by rewrite (total_del _ _ _ _ uq hp) -addzA /=.
qed.

lemma history_snapshot ps states : uniq ps => 0 < L.tau =>
  history ps L.init states =>
  L.inv (L.last_state L.init states) /\ total (L.last_state L.init states) ps <= L.tau.
proof.
move=> uq pos.
have ind : forall s, L.inv s => total s ps <= L.tau => history ps s states =>
  L.inv (L.last_state s states) /\ total (L.last_state s states) ps <= L.tau.
+ elim: states => //= st rest ih s hi hc [step tail].
  have [hi' hc'] := component_preserved _ _ _ uq hi hc step.
  exact (ih st hi' hc' tail).
have cap : total L.init ps <= L.tau by rewrite empty_total; exact (ltzW _ _ pos).
exact (ind L.init (L.init_inv pos) cap).
qed.

lemma size_entries s ps : L.inv s => size (entries s ps) = total s ps.
proof.
move=> [counts _]; elim: ps => //= p ps ih; by rewrite size_cat ih (counts p).
qed.

lemma member_entries s ps p a : p \in ps => a \in L.accs s p => a \in entries s ps.
proof.
elim: ps => //= q ps ih [-> | hp] ha; rewrite mem_cat.
+ by left.
+ right; exact (ih hp ha).
qed.

(* Each SSO test uses a fresh session on the same snapshot. The IdP can
   issue only for a member of the ppid bucket. The RP's ka and kr come
   from its record for precisely the claimed aid. *)
op can_auth (st : L.state) (ps : group list) (ku : exp) (aid : group) =
  exists (kr ka xi t : exp) (p a s : group),
    aid = (g ^ kr) ^ ka /\ p \in ps /\ a \in L.accs st p /\
    t <> zero /\ rp_checks (mask (g ^ ku) p a s t) kr ka xi.

lemma snapshot_account_witness st ps ku aid : can_auth st ps ku aid =>
  aid ^ ku \in entries st ps.
proof.
move=> [kr ka xi t p a s [-> [hp [ha [nz ok]]]]].
have [_ [ea _]] := verified_request _ _ _ _ _ _ _ _ nz ok.
rewrite -ea; exact (member_entries st ps p a hp ha).
qed.

lemma thrsound_snapshot ps states ku aids :
  uniq ps => 0 < L.tau => history ps L.init states => ku <> zero => uniq aids =>
  all (can_auth (L.last_state L.init states) ps ku) aids =>
  size aids <= total (L.last_state L.init states) ps /\
  total (L.last_state L.init states) ps <= L.tau.
proof.
move=> uq pos hist nz unique /allP tests.
pose st := L.last_state L.init states.
have [hi cap] := history_snapshot _ _ uq pos hist.
split; last exact cap.
rewrite -(size_entries st ps hi) -(size_map (fun aid => aid ^ ku) aids).
apply uniq_leq_size.
+ rewrite map_inj_in_uniq; [by move=> x y _ _; apply cancel_mask | exact unique].
+ move=> a /mapP [aid [ha ->]]; apply snapshot_account_witness; exact (tests aid ha).
qed.

(* Signature bytes matter for SRes_User's unchanged forwarding condition.
   verify is the concrete RP verification interface. A record contains one
   successful IdP issuance for this instance and an arbitrary earlier log. *)
type signature.
type vkey.
type token = payload * signature.
op verify : vkey -> payload -> signature -> bool.
type trial = {
  inst : instance_id; req_origin : instance_id; res_origin : instance_id;
  before3 : deliveries; before5 : deliveries;
  prior : (instance_id * token) list;
  user_key : exp; rp_key : exp; account_key : exp; challenge : exp;
  raw_p : group; raw_a : group; raw_s : group; theta : exp;
  issued_sig : signature; candidate : token
}.

op issued (x : trial) : token =
  (mask (g ^ x.`user_key) x.`raw_p x.`raw_a x.`raw_s x.`theta, x.`issued_sig).
op account_id (x : trial) = (g ^ x.`rp_key) ^ x.`account_key.
op valid_candidate vk (x : trial) = verify vk x.`candidate.`1 x.`candidate.`2.
op previous_token (x : trial) = x.`candidate \in map snd x.`prior.
op unissued vk (x : trial) =
  valid_candidate vk x /\ x.`candidate <> issued x /\ !previous_token x.

(* The origin on a delivered, previously issued object is authenticated.
   An arbitrary unissued candidate still reaches signature verification.
   Each successful S3 issuance consumes the instance's unique S3 slot. *)
op admissible (x : trial) =
  !(x.`inst \in map fst x.`prior) /\
  all (fun (r : instance_id * token) =>
    r.`2 = x.`candidate => x.`candidate <> issued x => r.`1 = x.`res_origin) x.`prior.

op accepts vk (x : trial) =
  admissible x /\
  receive x.`before3 x.`inst x.`req_origin IdPRequest <> None /\
  receive x.`before5 x.`inst x.`res_origin RPResponse <> None /\
  x.`theta <> zero /\ valid_candidate vk x /\
  rp_checks x.`candidate.`1 x.`rp_key x.`account_key x.`challenge.

lemma delivery_origin log n o step :
  receive log n o step <> None => o = n /\ !((o,step) \in log).
proof. rewrite /receive; case: (n = o /\ !((n,step) \in log)) => //= -[-> h]; done. qed.

lemma accepted_record vk x :
  accepts vk x => !unissued vk x => x.`candidate = issued x.
proof.
move=> [[fresh /allP bound] [_ [d5 [_ [vf _]]]]].
have [orig _] := delivery_origin _ _ _ _ d5.
rewrite /unissued vf /=; case: (x.`candidate = issued x) => //= distinct.
apply/negP; rewrite /previous_token => /mapP [r [hr eqtok]].
have h := bound r hr; have same : r.`1 = x.`inst by rewrite -orig; apply h; [by rewrite eqtok | exact distinct].
have known : r.`1 \in map fst x.`prior by exact (map_f fst x.`prior r hr).
by rewrite same fresh in known.
qed.

op replay_or_deviation (x : trial) =
  (x.`req_origin,IdPRequest) \in x.`before3 \/
  (x.`res_origin,RPResponse) \in x.`before5 \/
  !(x.`raw_p = (g ^ x.`rp_key) ^ x.`user_key /\
    x.`raw_a = account_id x ^ x.`user_key /\
    x.`raw_s = (account_id x ^ x.`challenge) ^ x.`user_key) \/
  x.`candidate <> issued x.

lemma sessionbind_win_implies_unissued vk x :
  accepts vk x => replay_or_deviation x => unissued vk x.
proof.
move=> acc; case: (unissued vk x) => // bad.
have eqt := accepted_record _ _ acc bad.
have [_ [d3 [d5 [nz [_ rp]]]]] := acc.
have [_ f3] := delivery_origin _ _ _ _ d3.
have [_ f5] := delivery_origin _ _ _ _ d5.
rewrite eqt /issued /= in rp.
have raw := verified_request _ _ _ _ _ _ _ _ nz rp.
by rewrite /replay_or_deviation /account_id f3 f5 raw eqt.
qed.

lemma sessionbind_probability (d : trial distr) vk :
  mu d (fun x => accepts vk x /\ replay_or_deviation x) <= mu d (unissued vk).
proof. apply mu_sub => x [acc dev]; exact (sessionbind_win_implies_unissued vk x acc dev). qed.

(* One fixed snapshot for all trials. The IdP reads the same authenticated
   user's bucket and the RP record determines aid in each tested session. *)
op snapshot_test vk st (ps : group list) ku (x : trial) =
  accepts vk x /\ x.`user_key = ku /\ (g ^ x.`rp_key) ^ ku \in ps /\
  x.`raw_a \in L.accs st x.`raw_p.

lemma snapshot_test_auth vk st ps ku x :
  snapshot_test vk st ps ku x => !unissued vk x => can_auth st ps ku (account_id x).
proof.
move=> [acc [eu [hp ha]]] bad.
have eqt := accepted_record _ _ acc bad.
have [_ [_ [_ [nz [_ rp]]]]] := acc.
rewrite eqt /issued /= in rp.
have [ep _] := verified_request _ _ _ _ _ _ _ _ nz rp.
have bucket : x.`raw_p \in ps by rewrite ep eu.
exists x.`rp_key x.`account_key x.`challenge x.`theta x.`raw_p x.`raw_a x.`raw_s.
by rewrite /account_id -eu.
qed.

lemma thrsound_tests vk ps states ku (xs : trial list) :
  uniq ps => 0 < L.tau => history ps L.init states => ku <> zero =>
  uniq (map account_id xs) =>
  all (snapshot_test vk (L.last_state L.init states) ps ku) xs =>
  (total (L.last_state L.init states) ps < size xs \/
   L.tau < total (L.last_state L.init states) ps) =>
  has (unissued vk) xs.
proof.
move=> uq pos hist nz ids /allP checked viol.
case: (has (unissued vk) xs) => hhas //.
move/hasPn: hhas => good.
have hs : all (can_auth (L.last_state L.init states) ps ku) (map account_id xs).
+ apply/allP => aid /mapP [x [hx ->]].
  exact (snapshot_test_auth _ _ _ _ _ (checked x hx) (good x hx)).
have [cnt cap] := thrsound_snapshot _ _ _ _ uq pos hist nz ids hs.
rewrite size_map in cnt.
case: viol; first by rewrite ltzNge cnt.
by rewrite ltzNge cap.
qed.

op thrsound_win vk ps states ku (xs : trial list) =
  let st = L.last_state L.init states in
  uniq (map account_id xs) /\ all (snapshot_test vk st ps ku) xs /\
  (total st ps < size xs \/ L.tau < total st ps).

lemma thrsound_probability (d : trial list distr) vk ps states ku :
  uniq ps => 0 < L.tau => history ps L.init states => ku <> zero =>
  mu d (thrsound_win vk ps states ku) <= mu d (has (unissued vk)).
proof.
move=> uq pos hist nz; apply mu_sub => xs [ids [tested violation]].
exact (thrsound_tests vk ps states ku xs uq pos hist nz ids tested violation).
qed.

(* Classify the residual event without assuming strong unforgeability from
   EUF-CMA. Changing only signature bytes matters to the printed SRes_User
   comparison. The log here covers earlier trials and the current issuance. *)
op signed_tokens (x : trial) = issued x :: map snd x.`prior.
op fresh_message vk (x : trial) =
  valid_candidate vk x /\ !(x.`candidate.`1 \in map fst (signed_tokens x)).
op alternate_signature vk (x : trial) =
  valid_candidate vk x /\ x.`candidate.`1 \in map fst (signed_tokens x) /\
  !(x.`candidate \in signed_tokens x).

lemma unissued_cases vk x :
  unissued vk x <=> fresh_message vk x \/ alternate_signature vk x.
proof.
have no_token : !(x.`candidate.`1 \in map fst (signed_tokens x)) =>
                !(x.`candidate \in signed_tokens x).
+ move=> absent; apply/negP => h; have hm := map_f fst (signed_tokens x) x.`candidate h.
  by move: absent; rewrite hm.
rewrite /fresh_message /alternate_signature.
have split_token : unissued vk x <=>
  valid_candidate vk x /\ !(x.`candidate \in signed_tokens x).
+ rewrite /unissued /previous_token /signed_tokens /=; by case: (x.`candidate = issued x).
rewrite split_token.
case: (x.`candidate.`1 \in map fst (signed_tokens x)) => //= absent.
by rewrite (no_token absent).
qed.

(* The outer test groups distinct (uid,rid,aid) claims by (uid,rid).
   Each component may have its own certified threshold. *)
type counts = int * int * int.
op totals (cs : counts list) : counts =
  with cs = [] => (0,0,0)
  with cs = c :: rest =>
    (c.`1 + (totals rest).`1, c.`2 + (totals rest).`2, c.`3 + (totals rest).`3).

lemma aggregate_counts cs :
  all (fun (c : counts) => c.`1 <= c.`2 /\ c.`2 <= c.`3) cs =>
  (totals cs).`1 <= (totals cs).`2 /\ (totals cs).`2 <= (totals cs).`3.
proof.
elim: cs => //= c rest ih [[hc hk] tail].
have [hn hb] := ih tail; split.
+ apply (lez_trans (c.`2 + (totals rest).`1)); by rewrite ?lez_add2r ?lez_add2l.
+ apply (lez_trans (c.`3 + (totals rest).`2)); by rewrite ?lez_add2r ?lez_add2l.
qed.

(* A chosen-message adversary may prepare any endpoint. Its claimed signing
   history is checked against the challenger's actual signing log. *)
type skey.
module type Scheme = {
  proc keygen() : vkey * skey
  proc sign(sk : skey, m : payload) : signature
}.
module type Sign = { proc sign(m : payload) : signature }.
module type EndpointAdversary (O : Sign) = { proc run(vk : vkey) : trial }.

module Signing (S : Scheme) = {
  var sk : skey
  var log : token list
  proc sign(m : payload) : signature = {
    var sig;
    sig <@ S.sign(sk,m);
    log <- (m,sig) :: log;
    return sig;
  }
}.

module Endpoint (S : Scheme, A : EndpointAdversary) = {
  proc main() : bool * bool = {
    var vk, x, win, forgery;
    (vk,Signing.sk) <@ S.keygen();
    Signing.log <- [];
    x <@ A(Signing(S)).run(vk);
    win <- perm_eq Signing.log (signed_tokens x) /\ accepts vk x /\ replay_or_deviation x;
    forgery <- valid_candidate vk x /\ !(x.`candidate \in Signing.log);
    return (win,forgery);
  }
}.

module type Forger (O : Sign) = { proc forge(vk : vkey) : token }.
module Extract (A : EndpointAdversary, O : Sign) = {
  proc forge(vk : vkey) : token = {
    var x;
    x <@ A(O).run(vk);
    return x.`candidate;
  }
}.
module StrongCMA (S : Scheme, B : Forger) = {
  proc main() : bool = {
    var vk, tok;
    (vk,Signing.sk) <@ S.keygen();
    Signing.log <- [];
    tok <@ B(Signing(S)).forge(vk);
    return verify vk tok.`1 tok.`2 /\ !(tok \in Signing.log);
  }
}.

lemma endpoint_forgery vk x log : perm_eq log (signed_tokens x) =>
  accepts vk x => replay_or_deviation x =>
  valid_candidate vk x /\ !(x.`candidate \in log).
proof.
move=> perm acc dev; have [vf [ne old]] := sessionbind_win_implies_unissued _ _ acc dev.
split; first exact vf.
rewrite (perm_eq_mem _ _ perm) /signed_tokens /=; by rewrite ne /=; exact old.
qed.

lemma sessionbind_cma (S <: Scheme {-Signing}) (A <: EndpointAdversary {-Signing,-S}) &m :
  Pr[Endpoint(S,A).main() @ &m : res.`1] <=
  Pr[StrongCMA(S,Extract(A)).main() @ &m : res].
proof.
byequiv (_ : ={glob A, glob S} ==> res{1}.`1 => res{2}) => //.
proc; inline Extract(A,Signing(S)).forge.
wp.
call (_: ={glob Signing,glob S}).
+ proc; wp; call (_: true); skip => />.
wp; call (_: true); skip => />.
move=> keys x log perm fresh bound d3 d5 nz vf hp ha hs dev.
have acc : accepts keys.`1 x by rewrite /accepts /admissible /rp_checks; progress.
by have [_ out] := endpoint_forgery keys.`1 x log perm acc dev.
qed.

lemma unique_signatures_suffice vk x :
  (forall m s s', verify vk m s => verify vk m s' => s = s') =>
  all (fun (tok : token) => verify vk tok.`1 tok.`2) (signed_tokens x) =>
  unissued vk x => fresh_message vk x.
proof.
move=> unique /allP valid /unissued_cases [// | [vc [seen absent]]].
move/mapP: seen => [[m sig0] [inlog eqm]].
have verified := valid (m,sig0) inlog.
have eqs : x.`candidate.`2 = sig0.
+ apply (unique m); [by rewrite -eqm | exact verified].
have eqtok : x.`candidate = (m,sig0) by move: eqm eqs; case: x.`candidate => [m1 s1] /= -> ->.
by move: absent; rewrite eqtok inlog.
qed.

(* A positive threshold test for the ledger and algebraic acceptance checks. *)
lemma honest_rp_checks (u : group) (kr ka xi t : exp) :
  let p = u ^ kr in let a = p ^ ka in let s = a ^ xi in
  rp_checks (mask u p a s t) kr ka xi.
proof. by rewrite /rp_checks /mask /= !(swap_exponents _ _ t). qed.

lemma first_registration_counts (ku kr ka xi t : exp) :
  let p = (g ^ kr) ^ ku in let aid = (g ^ kr) ^ ka in
  let a = aid ^ ku in let st = L.do_reg L.init p a in
  0 < L.tau => ku <> zero => t <> zero =>
  history [p] L.init [st] /\ can_auth st [p] ku aid /\ total st [p] = 1.
proof.
move=> p aid a st pos nzku nzt.
have reg : L.is_reg L.init st p a by rewrite /L.is_reg /L.can_reg L.init_ctr L.init_accs /=.
have step : component_step [p] L.init st.
+ right; left; exists p a; by rewrite mem_head empty_total.
split; first by rewrite /history /=.
split; last by rewrite /total /= L.reg_ctr L.init_ctr.
exists kr ka xi t p a (a ^ xi).
have ha : a \in L.accs st p by rewrite /st L.reg_accs mem_head.
have hp : p = (g ^ ku) ^ kr by rewrite /p swap_exponents.
have ea : a = p ^ ka by rewrite /a /aid /p (swap_exponents (g ^ kr) ka ku).
rewrite mem_head ha nzt /= ea hp.
exact (honest_rp_checks (g ^ ku) kr ka xi t).
qed.

(* An adaptive preparation can correlate the audit state, selected keys and
   all probes. The history remains a witness checked by the experiment. *)
type threshold_audit = {
  versions : group list;
  preparation : L.state list;
  joined_key : exp;
  probes : trial list
}.

op audit_win vk (a : threshold_audit) =
  uniq a.`versions /\ 0 < L.tau /\
  history a.`versions L.init a.`preparation /\ a.`joined_key <> zero /\
  thrsound_win vk a.`versions a.`preparation a.`joined_key a.`probes.

lemma thrsound_adaptive_snapshot vk (d : threshold_audit distr) :
  mu d (audit_win vk) <= mu d (fun a => has (unissued vk) a.`probes).
proof.
apply mu_sub => a [uq [pos [hist [nz [ids [tested viol]]]]]].
exact (thrsound_tests vk a.`versions a.`preparation a.`joined_key a.`probes
  uq pos hist nz ids tested viol).
qed.

lemma sessionbind_multiple_endpoints vk (d : trial list distr) :
  mu d (has (fun x => accepts vk x /\ replay_or_deviation x)) <=
  mu d (has (unissued vk)).
proof.
apply mu_sub => xs /hasP [x [mem [acc dev]]].
apply/hasP; exists x; split; first exact mem.
exact (sessionbind_win_implies_unissued vk x acc dev).
qed.
