---
title: "PellMell"
date: 12-16-2026
excerpt: HackTheBox Challenge - Insane
cover: ../uploads/cover_pellmell.jpg
tags: biased-nonce ECDSA leakage, lattice-based partial prime exposure attack
---

Welcome back to my writeup! It's been a while since my last writeup, but we're finally back with another interesting challenge! This time, we'll be diving into a rather unconventional cryptographic challenge that combines multiple mathematical concepts and cryptographic weaknesses into one complex attack chain.

Before we begin, bear with me because this one is going to get quite complex! We'll be dealing with some non-trivial cryptographic concepts, mathematical relationships, and a few techniques that require careful analysis. I'll do my best to break everything down step by step so we can understand not just how the solution works, but also why it works.

The challenge revolves around chaining two distinct techniques: a biased-nonce ECDSA leakage, which reveals information about the upper half of an RSA prime, followed by a lattice-based partial prime exposure attack against a cubic-Pell RSA variant.

By carefully analyzing the leaked information and exploiting the mathematical relationships between the cryptographic components, we can progressively recover enough information to factor a 1024-bit RSA modulus and reconstruct an unusually large 665-bit private exponent.

But that's not where the challenge ends!

With the private exponent recovered, we can move on to the final stage: reversing the cubic-Pell-based encryption mechanism, undoing its mathematical transformation, and ultimately extracting the flag.

What makes this challenge particularly interesting is how it brings together different areas of cryptography, from ECDSA nonce weaknesses and RSA factorization to lattice-based techniques and non-standard encryption constructions.

Let's break down the challenge, understand the underlying vulnerabilities, and walk through the reasoning behind each stage. **Maximum effort!**

---

For this challenge, we are given two files one is the `chall.py` and `output.json`:

Here's the `chall.py`

```python
#!/usr/bin/env python3
import json, os, sys
from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes, getPrime, GCD

_Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF
_R = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
_Wx = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7
_Wy = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F

def _tm(A, B, g, n):
    a1,a2,a3 = A; b1,b2,b3 = B
    return ((a1*b1+g*(b2*a3+a2*b3))%n,(b1*a2+a1*b2+g*a3*b3)%n,(a2*b2+b1*a3+a1*b3)%n)

def _te(A, x, g, n):
    R = (1,0,0); B = A; x = int(x)
    while x > 0:
        if x & 1: R = _tm(R, B, g, n)
        B = _tm(B, B, g, n); x >>= 1
    return R

def _ea(P, Q):
    if P is None: return Q
    if Q is None: return P
    x1,y1 = P; x2,y2 = Q
    if x1 == x2:
        if y1 != y2: return None
        l = (3*x1*x1-3)*pow(2*y1,-1,_Q)%_Q
    else:
        l = (y2-y1)*pow(x2-x1,-1,_Q)%_Q
    x3 = (l*l-x1-x2)%_Q; y3 = (l*(x1-x3)-y1)%_Q
    return (x3,y3)

def _em(k, P):
    R = None; S = P; k = int(k)
    while k > 0:
        if k & 1: R = _ea(R, S)
        S = _ea(S, S); k >>= 1
    return R

def _sg(h, d, k):
    T = _em(k, (_Wx,_Wy)); r = T[0]%_R
    return (r, pow(k,-1,_R)*(h+d*r)%_R)

def _cr(a, p):
    return pow(a, (p-1)//3, p) == 1

def _cb(a, p):
    a = a%p
    if a == 0: return 0
    if not _cr(a, p): return None
    s,t = 0,p-1
    while t%3==0: s+=1; t//=3
    g = 2
    while _cr(g,p): g+=1
    M=s; c=pow(g,t,p); tt=pow(a,t,p)
    R=pow(a,(t+1)//3 if t%3==2 else (2*t+1)//3,p)
    if t%3==0:
        R=pow(a,t//3,p); w=pow(g,(p-1)//3,p)
        for j in range(3):
            x=R*pow(w,j,p)%p
            if pow(x,3,p)==a%p: return x
    while True:
        if tt==1: return R
        i=1; tmp=pow(tt,3,p)
        while tmp!=1: tmp=pow(tmp,3,p); i+=1
        if i>=M: return None
        b=pow(c,pow(3,M-i-1,p-1),p); M=i
        R=R*b%p; tt=tt*pow(b,3,p)%p; c=pow(b,3,p)

def main():
    try:
        with open("flag.txt") as f: F = f.read().strip().encode()
    except FileNotFoundError:
        F = b"HTB{fake_flag_for_testing}"

    while True:
        p = getPrime(512)
        if p%3==1: break
    while True:
        q = getPrime(512)
        if q%3==1 and q!=p: break
    if p<q: p,q=q,p
    N=p*q; L=(p-1)**2*(q-1)**2
    nb=int(1024*0.65)
    while True:
        d=getPrime(nb)
        if GCD(d,L)==1: break
    e=pow(d,-1,L)
    while True:
        r=int.from_bytes(os.urandom(64),'big')%N
        if r>1 and GCD(r,N)==1: break
    g=pow(r,3,N)
    for i in range(256):
        m=bytes_to_long(F+bytes([i]))
        v=(1-pow(m,3,N))*pow(g,-1,N)%N
        vp,vq=v%p,v%q
        if _cr(vp,p) and _cr(vq,q):
            yp,yq=_cb(vp,p),_cb(vq,q)
            if yp is not None and yq is not None:
                ym=(int(yp)*(q*pow(q,-1,p))+int(yq)*(p*pow(p,-1,q)))%N
                if (pow(m,3,N)+g*pow(ym,3,N))%N==1: break
    else:
        sys.exit(1)
    M=(m,ym,0); C=_te(M,e,g,N)
    assert _te(C,d,g,N)==M
    K=262; sk=p>>K; assert sk<_R
    W=_em(sk,(_Wx,_Wy))
    sigs=[]
    for i in range(5):
        msg=f"diagnostic_check_{i:04d}".encode()
        h=int.from_bytes(sha256(msg).digest(),'big')%_R
        while True:
            k=int.from_bytes(os.urandom(31),'big')
            if 1<k<_R: break
        rv,sv=_sg(h,sk,k)
        if rv==0 or sv==0: continue
        sigs.append({"msg":msg.decode(),"h":hex(h),"r":hex(rv),"s":hex(sv)})
    out={
        "curve_info":"P_c(N): u^3 + c*v^3 + c^2*w^3 - 3c*u*v*w = 1 (mod N)",
        "key_equation":"e*d ≡ 1 (mod (p-1)^2 * (q-1)^2)",
        "N":hex(N),"e":hex(e),"c":hex(g),
        "ciphertext":{"u":hex(C[0]),"v":hex(C[1]),"w":hex(C[2])},
        "ecdsa_curve":"secp384r1",
        "ecdsa_pubkey":{"x":hex(W[0]),"y":hex(W[1])},
        "ecdsa_generator":{"x":hex(_Wx),"y":hex(_Wy)},
        "ecdsa_order":hex(_R),
        "signatures":sigs,
        "note":"The diagnostic ECDSA key was derived from internal system parameters."
    }
    with open("output.json","w") as f: json.dump(out,f,indent=2)

if __name__=="__main__":
    main()
```

And here's the `output.json`:

```json
{
  "curve_info": "P_c(N): u^3 + c*v^3 + c^2*w^3 - 3c*u*v*w = 1 (mod N)",
  "key_equation": "e*d \u2261 1 (mod (p-1)^2 * (q-1)^2)",
  "N": "0x89000dde255ce27b76959a9aa343378abbe7802cb7a7a11461be01948f6164fefa03c9af521666f752eca9b813013524e0ba453635b8857968a7537aa8cd33e2c679f895841426e1a77f8886a2079b6446f8ea37e6cfb3e4f3e24e1ef65f2cd3b7f23fc077c902e279f073fc6d60f8c01d52784b926fc4aeea4a261dfe854a91",
  "e": "0x3b86a4a82ff22978830ae9dba802825974feb688ce0834809c9c4f596ef421a75cbf36fe0b2a5025650f93f43c0d79e4405e968d19967cc7c61351169d9747cde25ed529fb15ee94fa388961a66e2f5872ee9cc047f5b29a4f1755dbd25dacdbb18485bc85832d435c05b9efc79d32e072daca296cc472444c090019122205e2363e4f9e261075ec5bb4af7d0526eaded0e1364582b8514f1c5ec0c399dff501aec38abb468d6665b4de0b2e8df1a9aacfbba226a9de096fefef8f11d75d0884af25460306babc3786f7a5d22ba7ab05fd8e4491b3dad9429295b654e1f77017fa31cdb155c48b4167af39718ef17806cf0aa2d9e7f630257547c5c881a283a5",
  "c": "0x4d3eb1ef60110daff78b89b9fe421ce47222f5aab5de3d583cb0e0d6da1ec3e7a710eb4af5cd5b84b043de9dfe475de29343587ceb67119990908ecacf413f1c598642b158cb7ae21aca58d44f177b45a3da47f0878ca9f7481463adab658e0ce734f33eeaef4468597e55a2960145b4548bd8a087ce6d17fbdf58e9bd02ef9e",
  "ciphertext": {
    "u": "0x4d5c953d1c476685f745b2d29e6d39fb322276c0d3b253f1f3c214d9c6a8b55c7eb26f76a6d53a94c6d4686f194727d2c2bddf6a4aeb9c1a86f824dc9e08c8173bea50a367324413c5e94047f52d1ce7df0d830be891c2c59611fe85173f88d77f53f0283fcc94d7859bc75ea2b6910e245616af473737dd3024d2f9e8a80b74",
    "v": "0x37e5e6b0d04bf65ba89f4b606ea9229975b2563dba3f4c1a27f4ea752162a871e6452c99f3884d7464ab199318f576c79a18ece5c9adad6b976a24c2ac0af7bb172a3ec006ade13f66470aa493c4c014ca9ce1f9c96c197745e9c5314b3e1356083ee629de3a531f9d776651e481b561e055fe58e033caa4c33bf24e3526fdb3",
    "w": "0x2b5e4f6a8900c54ebb385f958932cc6e15bfcb1593da84ce8e2bf37da9cb136d9f8da2d167966fde1311f73db29ef290d9eabaa007941fba199edc868f3b03d13530cd16f4e8c83b70bba1d6f1657329702cc3bdd9b972c866ce8e5da6ee3025f31c1c0d8eef1c040ce9803da787aff01539dc58413958bc9aacf7a5a137993"
  },
  "ecdsa_curve": "secp384r1",
  "ecdsa_pubkey": {
    "x": "0xae825e0bea1f57851418ed0a876ddaf8e1d98c76c3899195e9d64ccfd6e03260ece16e346d20e8c4917c0cd7a708613f",
    "y": "0x898710d2c449691b0892fc317cfb19b2a82987f5c0ff9b322e46c7d834a45b59e42ca42f7c599b4bfa3577b8a3adcbaf"
  },
  "ecdsa_generator": {
    "x": "0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
    "y": "0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
  },
  "ecdsa_order": "0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
  "signatures": [
    {
      "msg": "diagnostic_check_0000",
      "h": "0xe31c5de335ddd75617c220642a95ca27ed48394389cf7a62c7eb217d5b1a6004",
      "r": "0xa42177e83b5f778f163715d9bdf64d5a1142931960afb1088539fd97f0d4d204e973024159995886f57b9385f480aea5",
      "s": "0x2c73864fe6d2ab3b1d2224ec8d961ef80f0a9d96b46d5b0baec7c7d5232f0ff413586bce0f97e49b5c7aa28f7c7d6301"
    },
    {
      "msg": "diagnostic_check_0001",
      "h": "0x89015c235175071cd9c4a3a33e98ce44d8e291710d7ce091dd3976ab42a8abb9",
      "r": "0x4d2224b269df35a529700b65b0aeeba074b869c5b92ad0653de9ecc58e6caf2d867251efb446d2f4ce6603a5c39abe39",
      "s": "0x48bf108f54d503b506829e8b7cd6bea1de60849c911a74c5d4499bd50324274ad30db92342926765b35bbd8e899d0d16"
    },
    {
      "msg": "diagnostic_check_0002",
      "h": "0x42864ff9e587ea0da237ff4befa08be866de26093c263c42cc419c1283386bba",
      "r": "0x4fec6ac6037bdaa0cc1dc2e6d5c5fb54a62609954495e9eeed7b9d6083eb11a6b527b11689cb83142d0ea59bf43e339b",
      "s": "0x875d9e0125a2396e1bf95e5f0d619e41039bb180224e1aefad458feaf33d99d83c5e860900a6ed090c3ae1a5848694ad"
    },
    {
      "msg": "diagnostic_check_0003",
      "h": "0xcc00781dbf4fc9daf731dc4b7f5d33758ec77bd16ef953b7e8485ff864708d43",
      "r": "0x70986e5a9e8d4dadb89213a80c3085c122e6ef6b84a1bc76536b3434a0376b91b00c9062180cb7e11057c19ade38ea5e",
      "s": "0x6370d6b215bbcbc262b757d2e6863ea45ac9b293176d8274afa2b4a4e721ff58fb96de32ebae4ffad4951c840c254792"
    },
    {
      "msg": "diagnostic_check_0004",
      "h": "0xcbab7896c193084057e0180341fab2dbaffa844c451bde305a0d79bd3a730c2f",
      "r": "0x52356203a4f121c80a49a7c4021619c540662dee56c2ea4de3e71affb2746ab59d0a51522919ccd3ec661a6b6d91bc62",
      "s": "0xd1615099cbeb606fb151895288865bcac7bbc25b955294ea3bfe63ae6e778abdd4fd54c86f2793512abe3183993ea829"
    }
  ],
  "note": "The diagnostic ECDSA key was derived from internal system parameters."
}
```

## 1. What are we even looking at?

`chall.py` builds an RSA-like public key over the **cubic Pell curve**

$$
\mathcal{P}_c(N):\quad u^3 + c\,v^3 + c^2 w^3 - 3c\,u\,v\,w \equiv 1 \pmod{N}, \qquad N = pq,
$$

a variant of RSA where ordinary integers are swapped out for triples $(u,v,w)$ representing elements of $\mathbb{Z}_N[\omega]/(\omega^3-c)$. If you want the original scheme this is built on, it's [Nitaj, Adenan & Ariffin's cubic-Pell cryptosystem — read here](https://eprint.iacr.org/2024/385).

`output.json` hands us:

- `N`, `e` — the public modulus and exponent,
- `c` — the cubic non-residue defining the curve (called $g$ in the code),
- a ciphertext point $(u,v,w)$,
- an **ECDSA public key**, generator, order, and 5 signatures over `secp384r1`, described only as a "diagnostic key derived from internal system parameters."

That last bullet should set off alarms. Why would an RSA-flavored challenge ship a whole extra elliptic curve keypair and five signatures for no reason? It wouldn't. It's a side channel.

## 2. Okay, so what's the actual math we need?

### 2.1 The key equation

Nitaj–Seck's scheme (and the version in `chall.py`) ties $e$ and $d$ together via

$$
e\,d \equiv 1 \pmod{L}, \qquad L = (p-1)^2(q-1)^2,
$$

instead of the classical $\varphi(N)=(p-1)(q-1)$. Squaring it is what makes this *cubic* rather than ordinary RSA — it falls out of the unit-group order of $\mathbb{Z}_N[\omega]/(\omega^3-c)$ once you restrict to the norm-1 curve.

Here's the part that should worry you as an attacker: `chall.py` deliberately samples **$d$ as a 665-bit prime** (`nb = int(1024*0.65)`), so $d\approx N^{\delta}$ with $\delta = 665/1024\approx 0.6494$. That's enormous. Classical small-$d$ attacks — Wiener, Boneh–Durfee — only bite when $d$ is *small*. This scheme is specifically built to shrug those off.

So if the front door (small-$d$) is locked, what's left?

### 2.2 How the flag gets "encrypted"

The flag bytes (plus a one-byte counter, since the embedding below doesn't always succeed on the first try) are packed into an integer $m$, and a companion value $y_m$ is solved for so the point actually lies on the curve:

$$
y_m^3 \equiv (1 - m^3)\,c^{-1} \pmod N,
$$

via a modular cube root, CRT'd between $p$ and $q$ (both $\equiv 1\pmod 3$, chosen specifically so a cubic-residue version of Tonelli–Shanks works). The point $M=(m,y_m,0)$ is then raised to the $e$-th power under the curve's group law — exactly like textbook RSA's $c=m^e\bmod N$, just with a fancier "multiplication":

$$
(a_1,a_2,a_3)\odot(b_1,b_2,b_3) = \big(a_1b_1 + c(b_2a_3+a_2b_3),\;\; b_1a_2+a_1b_2+c\,a_3b_3,\;\; a_2b_2+b_1a_3+a_1b_3\big) \bmod N.
$$

Decryption is the same thing with $d$ instead of $e$. Which means the whole challenge reduces to one question: **can we get $d$?** And since $d$ lives mod $(p-1)^2(q-1)^2$, that really means: **can we factor $N$?**

---

## 3. Stage 1 — where does that ECDSA key come from?

Here's the twist `chall.py` has waiting for you:

```python
K = 262
sk = p >> K        # the top 250 bits of the 512-bit prime p
W  = sk * G         # secp384r1 public point
```

The "diagnostic" ECDSA private key *is* a truncation of the real RSA prime $p$. Recover `sk`, and you've recovered the top 250 bits of $p$ for free.

So how do you recover `sk` from five ECDSA signatures? Normally you can't — that's the whole point of ECDSA. But look at how the nonces were generated:

```python
k = int.from_bytes(os.urandom(31), 'big')   # 31 bytes = 248 bits
```

`secp384r1`'s order is a full 384-bit number, but every nonce here is capped at 248 bits — its top **136 bits are forced to zero**. That's a classic **biased-nonce leak**. From the signature equation

$$
s \equiv k^{-1}(h + sk\cdot r) \pmod R \iff k \equiv s^{-1}(h + sk\cdot r) \pmod R,
$$

a known range restriction on several nonces turns "recover the private key" into an instance of the **Hidden Number Problem**, which an LLL-reduced lattice solves directly (the [Boneh–Venkatesan HNP paper is a good starting point — read here](https://www.iacr.org/archive/crypto2001/21390200.pdf), and [Nguyen & Shparlinski's refinement for ECDSA is worth a look too — read here](https://www.di.ens.fr/~pnguyen/pub_NgSh02.pdf)). Five signatures, each contributing ~136 bits of "this nonce is suspiciously small," is comfortably enough.

That part had already been solved going in, so we didn't redo it — but should you ever trust a recovered secret without checking it? No. We recomputed $sk\cdot G$ by hand (plain Weierstrass arithmetic on `secp384r1`, using its own $a=-3$ and the given generator) and confirmed it lands exactly on the published public key:

```python
sk = p0 >> 262
assert ec_mul(sk, (Gx, Gy)) == (Wx, Wy)   # True
```

Good — that pins down $p_0 = sk \ll 262$ as a genuine MSB approximation of $p$, with exactly 262 unknown low bits out of 512. Now the real work starts.

---

## 4. Stage 2 — turning "half of $p$" into all of $N$

### 4.1 From a rough guess at $p$ to an exact equation

Let $s=p+q$. Since we know $p_0\approx p$, we get two free companion guesses:

$$
q_0=\left\lfloor N/p_0\right\rfloor\approx q,\qquad s_0=p_0+q_0\approx s,
$$

and define the *unknown correction*

$$
y_0 = (p-p_0)+(q-q_0) = s-s_0,
$$

which is small precisely because $p_0,q_0$ are decent approximations. Here's the trick that makes this whole attack work: notice that

$$
(p-1)(q-1) = N-s+1 = \big[(N+1)-s_0\big]-y_0 = c_0 - y_0,\qquad c_0:=(N+1)-s_0.
$$

So $L=(p-1)^2(q-1)^2=(c_0-y_0)^2$. Substitute that into $ed=vL+1$ (where $v=(ed-1)/L$ is some positive integer, and $w=1$ in this challenge's branch of the key equation) and you get an **exact integer identity**:

$$
e\,d = v_0\big(y_0^2-2c_0y_0+c_0^2\big)+w = f(v_0,y_0),\qquad f(v,y):=v\,(y^2+Ay+B)+w,
$$

with $A=-2c_0$, $B=c_0^2$ — the `A`, `B` you see computed in `solve.sage`. Since $f(v_0,y_0)=ed$ is an exact multiple of $e$, this collapses to a **small-root modular equation**:

$$
f(v,y)\equiv 0\pmod e,\qquad |v_0|<V,\ |y_0|<Y,
$$

in two unknowns that are much, much smaller than $N$. That's Coppersmith's method's whole reason for existing.

### 4.2 How small is "small", exactly?

- $v_0=(ed-1)/L\lesssim e\,d/L\approx e\,N^{\delta}/N^2$ — that's the bound `V` in the code.
- $y_0=(p-p_0)+(q-q_0)$. With $K=262$ **unknown** low bits of $p$, $|p-p_0|<2^{262}$, and $|q-q_0|$ comes out to roughly the same magnitude. So

$$
|y_0|\;\lesssim\;3\cdot N^{\gamma},\qquad \gamma:=\frac{K}{\log_2 N}=\frac{262}{1024}\approx 0.2559.
$$

Hold onto that $\gamma$. It's about to be the whole story.

### 4.3 How does Coppersmith actually find $(v_0,y_0)$?

Build a family of **shift polynomials**

$$
v^{u-i}\,y^{j}\,f(v,y)^{i}\,e^{\,m-i},\qquad 0\le i\le u\le m,\ j\in\{0,1\},
$$

plus some extra pure-$y$ shifts, all of which still vanish mod $e^m$ at $(v_0,y_0)$. Since $f$ mixes a degree-1 term in $v$ with a degree-2 term in $y$, a substitution $z:=vy^2+w$ keeps every shift linear in the monomial basis (the standard Jochemsz–May trick for $x\,H(y)+c_0$-shaped equations).

Stack the shifts as rows of an integer matrix, scaled by the bounds $V^aY^bZ^c$ on each monomial, and **LLL-reduce** it. Short vectors correspond — by Howgrave-Graham's lemma — to polynomials that vanish not just mod $e^m$ but *over the integers*, meaning they're genuine algebraic relations. Feed a handful of these into a **Gröbner basis** computation (back in $\mathbb Q[v,y]$, substituting $z=vy^2+w$), and — if the lattice really was short enough — it collapses to the single point $(v_0,y_0)$.

### 4.4 "No root found — try increasing m." Well how do we fix this?

Our first instinct, and the script's own suggestion, was: just bump `m` up. The reference implementation sets `Y = 3 * N**gamma` and documents `gamma` as "primes are balanced ($\approx 0.5$)," so we left it at 0.5 and cranked `m` from 3 to 4, to 5, to 6. Dimension climbed 26 → 40 → 57 → 77, the LLL step alone eventually took well over a minute — and every single time, **zero** candidate roots came back. Not "found a trivial root," not "found the wrong root." Zero. That's not a tuning problem, that's a sign the attack is structurally impossible as configured.

So — well, how *do* we fix this?

Here's the catch: `gamma=0.5` is only the right bound when **nothing about $p$ is known**, i.e. $y_0\sim p+q\sim 2\sqrt N$. That's not our situation — we have 250 known bits of $p$! Using the generic bound anyway isn't just "less efficient," it runs straight into a hard theoretical wall. The attack's success condition is

$$
\delta \;<\; 2-2\gamma\alpha,\qquad e\approx N^{\alpha}
$$

(Feng et al.'s partial-exposure bound, as refined in the line of work this attack is built on). In our instance $e$ is essentially a full-size residue mod $L\approx N^2$, so $\alpha\approx 2$. Plug in $\gamma=0.5$:

$$
\delta < 2-2(0.5)(2) = 0.
$$

Our $\delta\approx 0.6494$ can *never* satisfy $\delta<0$ — no matter how big you make $m$, no matter how long you let LLL run. The lattice was being built against a bound so loose it mathematically guarantees failure.

So what's the right fix? Use the $\gamma$ that the partial exposure actually *earns* us — the one we derived in §4.2:

$$
\gamma = \frac{262}{1024}\approx 0.2559 \;\Longrightarrow\; \delta < 2-2(0.2559)(2) = 0.9765.
$$

Our $\delta\approx 0.6494$ sails under that comfortably. And the result speaks for itself — with the corrected bound, $m=2$ (lattice dimension **15**) reduced in $0.14\,$s and the Gröbner step found the root on the first try:

```
[m=2] Building a lattice of dimension 15...
[m=2] Reducing with LLL(delta=0.99)... 0.1s
[m=2] Searching for roots (groebner)... 0.1s, 1 candidate(s)
FOUND (m=2):
p = 1221431879837619883464453577149286836277555404122421378705104341138812397182535344529485112...
q = 7876396699042459774756078609269677502849363459551070732593053368464344212714270862774345683...
d = 8592177503238351093769587457751049964725181116538157925656995404057666496357784629245032085...
```

One $\gamma$, one line of understanding why the generic default doesn't apply here — that's the entire fix. Recomputing $d=e^{-1}\bmod(p-1)^2(q-1)^2$ independently from the recovered $p,q$ matched the lattice's own answer exactly, which is a nice sanity check before we even touch the ciphertext.

---

## 5. Stage 3 — so, does it actually decrypt?

Decryption is the same group law, raised to the $d$-th power instead of $e$:

$$
M = C^{\odot d} = (m,\,y_m,\,z).
$$

There's a built-in integrity check here that's worth noticing: a genuine ciphertext always encodes a point whose third coordinate started at $0$. If decryption is correct, $z$ comes back out as exactly $0$ again. It did — which confirms $p,q,d$ were all correct before we even look at the bytes. Converting $m$ back to bytes and stripping `chall.py`'s one trailing counter byte (`F + bytes([i])`) gives the flag.

---

## 6. Final `solve.sage`

```python
"""
Stage 2 + 3: factor N using the partial-prime-exposure lattice attack,
then use the recovered d to decrypt the cubic-Pell ciphertext and print
the flag.

Setup (one time, on your machine):
    1. Install Sage (see notes at bottom of this file).
    2. Download the referenced repo next to this file:
         git clone https://github.com/mseckept/partial-prime-exposure-attack25
    3. Copy this file and output.json into that repo's folder
       (it needs utils.sage alongside it).
    4. Run:
         sage solve.sage
"""

import json, logging, time

load("utils.sage")   # from the attack repo

logging.basicConfig(level=logging.INFO)

data = json.load(open("output.json"))
N = Integer(int(data["N"], 16))
e = Integer(int(data["e"], 16))

# p0: known MSBs of p recovered in stage 1 (p >> 262 << 262)
p0 = Integer(0xe93658bdaa3c6f7ae5e2dcf1d9a1dd53d1d0eb2af1199d141b9e861ed7b4af400000000000000000000000000000000000000000000000000000000000000000)
q0 = N // p0

delta   = RR(665/1024)            # d was sampled as a 665-bit prime out of a 1024-bit N

# gamma is NOT "p,q are balanced" - it's the exponent bounding y0 = (p-p0)+(q-q0).
# gamma=0.5 means "nothing about p is known" (y0 ~ sqrt(N)), which is wrong here:
# we know 250 of p's 512 bits (K=262 unknown), so y0 < ~2^262 ~ N^(262/1024).
# With gamma=0.5 the attack's own theoretical condition (delta < 2 - 2*gamma*alpha,
# alpha~2 since e~N^2) requires delta<0 - impossible for our delta=0.65, which is
# exactly why m=4,5,6 all returned ZERO candidates. The tight gamma makes delta<0.976
# required, which our delta=0.65 satisfies.
K       = 262                     # unknown low bits of p (matches chall.py's K)
gamma   = RR(K/N.nbits())         # ~0.256, not 0.5

w       = 1                       # challenge uses e = d^{-1} mod L directly (e*d == 1 mod L)

START_M = 2                       # the tight gamma should need far less than m=6 now
MAX_M   = 5                       # dimension grows as (m+1)(m+2) + m(m+1)/2 -> 12, 20, 30, 42
LLL_DELTA = 0.99                  # stronger than the repo's default 0.8


def attempt(m):
    fr = ZZ["v", "y"]
    v, y = fr.gens()
    A = 2*(p0 + q0) - 2*(N + 1)
    B = (p0 + q0)**2 - 2*(N + 1)*(p0 + q0) + (N + 1)**2
    f = (v*(y**2 + A*y + B) + w).change_ring(ZZ)

    pr = ZZ["v", "y", "z"]
    v, y, z = pr.gens()
    qr = pr.quotient((v * y ** 2 + w) - z)

    V = int((8 * e * N ** delta) / (N ** 2))
    Y = int(3 * N ** gamma)
    Z = int(V * Y ** 2 + abs(w))

    tau = 1
    shifts = []
    for u in range(m + 1):
        for i in range(u + 1):
            for j in range(2):
                xshift = v ** (u - i) * y ** j * f ** i * e ** (m - i)
                shifts.append(qr(xshift).lift())
    for u in range(m + 1):
        for j in range(2, 2 + floor(tau * u)):
            yshift = y ** j * f ** u * e ** (m - u)
            shifts.append(qr(yshift).lift())

    monomials = set()
    for shift in shifts:
        monomials.add(shift.lm())

    print(f"[m={m}] Building a lattice of dimension {len(shifts)}...")
    L, monomials = create_lattice(pr, shifts, [V, Y, Z])

    print(f"[m={m}] Reducing with LLL(delta={LLL_DELTA}) (this is the slow step)...")
    t0 = time.time()
    L = reduce_lattice(L, LLL_DELTA)
    print(f"[m={m}] Reduced in {time.time() - t0:.1f}s")

    fr2 = f.parent(); v2, y2 = fr2.gens()
    polynomials = reconstruct_polynomials(
        L, f, e ** m, monomials, [V, Y, Z],
        preprocess_polynomial=lambda p: p(v2, y2, v2 * y2 ** 2 + w) if not isinstance(p, Integer) else p
    )

    print(f"[m={m}] Searching for roots (groebner)...")
    t0 = time.time()
    solutions = list(find_roots(fr2, polynomials, method="groebner"))
    print(f"[m={m}] Root search done in {time.time() - t0:.1f}s, {len(solutions)} candidate(s)")

    for sol in solutions:
        v0, y0 = sol[v2], sol[y2]
        if v0 != 0 and y0 != 0:
            return (v0, y0)
    return None


found = None
used_m = None
for m in range(START_M, MAX_M + 1):
    found = attempt(m)
    if found is not None:
        used_m = m
        break
    print(f"[m={m}] No root found - trying the next m.\n")

if found is None:
    print(f"No root found up to m={MAX_M} either.")
    print("Before raising MAX_M further (dimension grows fast and so does the")
    print("groebner step), double-check stage 1's p0: it must be an exact MSB")
    print("approximation of p with exactly the low 262 bits zeroed/unknown.")
else:
    v0, y0 = found
    zz = sqrt((y0 + p0 + q0) ** 2 - 4 * N)
    p = ((y0 + p0 + q0) + zz) // 2
    q = ((y0 + p0 + q0) - zz) // 2
    if p * q == N:
        if p < q:
            p, q = q, p
        d = inverse_mod(e, (p - 1) ** 2 * (q - 1) ** 2)
        print(f"FOUND (m={used_m}):")
        print("p =", p)
        print("q =", q)
        print("d =", d)
        with open("recovered.json", "w") as fh:
            json.dump({"p": str(p), "q": str(q), "d": str(d)}, fh)

        # ---- Stage 3: decrypt the cubic-Pell ciphertext with the recovered d ----
        # Same group law as chall.py's _tm/_te, over the cubic Pell curve
        # P_c(N): u^3 + c*v^3 + c^2*w^3 - 3c*u*v*w = 1 (mod N), c = data["c"].
        def _tm(A, B, g, n):
            a1, a2, a3 = A; b1, b2, b3 = B
            return (
                (a1 * b1 + g * (b2 * a3 + a2 * b3)) % n,
                (b1 * a2 + a1 * b2 + g * a3 * b3) % n,
                (a2 * b2 + b1 * a3 + a1 * b3) % n,
            )

        def _te(A, x, g, n):
            R = (1, 0, 0); B = A; x = int(x)
            while x > 0:
                if x & 1:
                    R = _tm(R, B, g, n)
                B = _tm(B, B, g, n)
                x >>= 1
            return R

        def long_to_bytes_(n):
            if n == 0:
                return b"\x00"
            nbytes = (int(n).bit_length() + 7) // 8
            return int(n).to_bytes(nbytes, "big")

        g_pell = int(data["c"], 16)
        u = int(data["ciphertext"]["u"], 16)
        v_ct = int(data["ciphertext"]["v"], 16)
        w_ct = int(data["ciphertext"]["w"], 16)
        Nint = int(N)

        Mdec = _te((u, v_ct, w_ct), int(d), g_pell, Nint)
        m_val, ym_val, z_val = Mdec
        print()
        print("Decrypted point (m, ym, z):", Mdec)
        if z_val != 0:
            print("WARNING: z component isn't 0 - decryption likely failed (wrong p/q/d?).")
        else:
            flag_bytes = long_to_bytes_(m_val)
            print("Decrypted bytes (incl. trailing counter byte):", flag_bytes)
            print("FLAG:", flag_bytes[:-1].decode(errors="replace"))
    else:
        print("p*q != N - the root found doesn't match, try a different m.")
```

---

## 7. The flag

```
HTB{REDACTED}
```

And that's where we'll leave things for now! No conclusion just yet, as we'll be putting this writeup on hold for a little while. Take this time to step away from the technical rabbit holes, recharge, enjoy the holidays, and spend some quality time with the people who matter most. Thank you for following along, and I hope you've learned something interesting from this walkthrough! Until the next breakdown, take care of yourselves, enjoy your well-deserved free time, and have a wonderful holiday season!

**Happy Holidays, everyone! See you in the next one!**
