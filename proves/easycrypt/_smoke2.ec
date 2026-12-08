require import AllCore Distr DBool.
require (*--*) DiffieHellman.

clone DiffieHellman as DH.
import DH.DDH DH.G DH.GP DH.FD DH.GP.ZModE.

lemma test_mul (x : exp) : x * 1 = x.
proof. by smt. qed.

lemma test_dt : is_lossless dt.
proof. exact dt_ll. qed.
