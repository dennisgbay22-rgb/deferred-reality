"""Manuscript 25: the signatures the cloud witnesses and signer need, in pure Python (the Lambda Python runtime has no
'cryptography'; shipping it would mean megabytes of code per region). Checked against 'cryptography' by
aws25/test_purecrypto.py.
  Ed25519 (RFC 8032): keygen from 32 random bytes, sign, verify (cofactorless, as RFC 8032 section 5.1.7).
  ECDSA P-256 with SHA-256: verify only (the signer's key may live in AWS KMS, which signs); DER signatures; public keys
  as SubjectPublicKeyInfo DER (KMS GetPublicKey) or the 65-byte uncompressed point."""
import hashlib, os
# ---------------------------------------------------------------- Ed25519
_p=2**255-19; _L=2**252+27742317777372353535851937790883648493
_d=-121665*pow(121666,_p-2,_p)%_p; _I=pow(2,(_p-1)//4,_p)
def _inv(x): return pow(x,_p-2,_p)
def _xrecover(y):
    xx=(y*y-1)*_inv(_d*y*y+1)%_p; x=pow(xx,(_p+3)//8,_p)
    if (x*x-xx)%_p: x=x*_I%_p
    if (x*x-xx)%_p: return None
    return x
_By=4*_inv(5)%_p; _Bx=_xrecover(_By)
if _Bx%2: _Bx=_p-_Bx
_B=(_Bx,_By,1,_Bx*_By%_p)                  # extended coordinates (X, Y, Z, T)
_O=(0,1,1,0)
def _add(P,Q):
    X1,Y1,Z1,T1=P; X2,Y2,Z2,T2=Q
    A=(Y1-X1)*(Y2-X2)%_p; B=(Y1+X1)*(Y2+X2)%_p; C=T1*2*_d*T2%_p; D=Z1*2*Z2%_p
    E=B-A; F=D-C; G=D+C; H=B+A
    return (E*F%_p,G*H%_p,F*G%_p,E*H%_p)
def _dbl(P):
    X1,Y1,Z1,_=P
    A=X1*X1%_p; B=Y1*Y1%_p; C=2*Z1*Z1%_p; H=A+B; E=H-(X1+Y1)**2; G=A-B; F=C+G
    return (E*F%_p,G*H%_p,F*G%_p,E*H%_p)
def _mul(s,P):
    Q=_O
    while s:
        if s&1: Q=_add(Q,P)
        P=_dbl(P); s>>=1
    return Q
_BT=[None]*256                              # the base point's doublings, for a faster fixed-base multiply
_t=_B
for _i in range(256): _BT[_i]=_t; _t=_dbl(_t)
def _mulB(s):
    Q=_O; i=0
    while s:
        if s&1: Q=_add(Q,_BT[i])
        s>>=1; i+=1
    return Q
def _enc(P):
    X,Y,Z,_=P; zi=_inv(Z); x=X*zi%_p; y=Y*zi%_p
    return (y|((x&1)<<255)).to_bytes(32,'little')
def _dec(b):
    if len(b)!=32: return None
    y=int.from_bytes(b,'little'); s=y>>255; y&=(1<<255)-1
    if y>=_p: return None
    x=_xrecover(y)
    if x is None or (x==0 and s): return None
    if (x&1)!=s: x=_p-x
    return (x,y,1,x*y%_p)
def _eq(P,Q):
    X1,Y1,Z1,_=P; X2,Y2,Z2,_=Q
    return (X1*Z2-X2*Z1)%_p==0 and (Y1*Z2-Y2*Z1)%_p==0
def _h(*bs): return int.from_bytes(hashlib.sha512(b''.join(bs)).digest(),'little')
def ed25519_keygen(seed=None):
    """(seed, public key): 32 bytes each."""
    seed=seed or os.urandom(32); h=hashlib.sha512(seed).digest()
    a=int.from_bytes(h[:32],'little'); a&=(1<<254)-8; a|=1<<254
    return seed,_enc(_mulB(a))
def ed25519_sign(seed,msg):
    h=hashlib.sha512(seed).digest(); a=int.from_bytes(h[:32],'little'); a&=(1<<254)-8; a|=1<<254
    A=_enc(_mulB(a)); r=_h(h[32:],msg)%_L; R=_enc(_mulB(r)); k=_h(R,A,msg)%_L
    return R+((r+k*a)%_L).to_bytes(32,'little')
def ed25519_verify(pub,msg,sig):
    if len(sig)!=64 or len(pub)!=32: return False
    A=_dec(pub); R=_dec(sig[:32]); s=int.from_bytes(sig[32:],'little')
    if A is None or R is None or s>=_L: return False
    k=_h(sig[:32],pub,msg)%_L
    return _eq(_mulB(s),_add(R,_mul(k,A)))
# ---------------------------------------------------------------- ECDSA P-256 (verify)
_P=2**256-2**224+2**192+2**96-1; _N=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
_A=_P-3; _Bc=0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
_G=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
def _jdbl(P):
    X,Y,Z=P
    if not Y: return (0,1,0)
    S=4*X*Y*Y%_P; M=(3*X*X+_A*pow(Z,4,_P))%_P; X3=(M*M-2*S)%_P; Y3=(M*(S-X3)-8*pow(Y,4,_P))%_P; Z3=2*Y*Z%_P
    return (X3,Y3,Z3)
def _jadd(P,Q):
    X1,Y1,Z1=P; X2,Y2,Z2=Q
    if not Z1: return Q
    if not Z2: return P
    U1=X1*Z2*Z2%_P; U2=X2*Z1*Z1%_P; S1=Y1*pow(Z2,3,_P)%_P; S2=Y2*pow(Z1,3,_P)%_P
    if U1==U2: return _jdbl(P) if S1==S2 else (0,1,0)
    H=(U2-U1)%_P; R=(S2-S1)%_P; H2=H*H%_P; H3=H*H2%_P; U1H2=U1*H2%_P
    X3=(R*R-H3-2*U1H2)%_P; Y3=(R*(U1H2-X3)-S1*H3)%_P; Z3=H*Z1*Z2%_P
    return (X3,Y3,Z3)
def _jaff(P):
    X,Y,Z=P
    if not Z: return None
    zi=pow(Z,_P-2,_P); return (X*zi*zi%_P,Y*zi*zi*zi%_P)
def _on_curve(x,y): return (y*y-(x*x*x+_A*x+_Bc))%_P==0
def p256_point(pub):
    """The public point from SubjectPublicKeyInfo DER (as KMS returns it) or a 65-byte uncompressed point."""
    if len(pub)>65: pub=pub[-65:]                     # SPKI for P-256 ends with the BIT STRING's 04||X||Y
    if len(pub)!=65 or pub[0]!=4: raise ValueError('not an uncompressed P-256 point')
    x=int.from_bytes(pub[1:33],'big'); y=int.from_bytes(pub[33:],'big')
    if not _on_curve(x,y): raise ValueError('point not on P-256')
    return (x,y)
def _der_sig(sig):
    """(r, s) from a DER ECDSA-Sig-Value."""
    if len(sig)<8 or sig[0]!=0x30: raise ValueError('not DER')
    i=2 if sig[1]<0x80 else 2+(sig[1]&0x7f); out=[]
    for _ in range(2):
        if sig[i]!=0x02: raise ValueError('not DER')
        n=sig[i+1]; out.append(int.from_bytes(sig[i+2:i+2+n],'big')); i+=2+n
    return out
def p256_verify(pub,msg,sig,prehashed=False):
    try:
        x,y=p256_point(pub); r,s=_der_sig(sig)
    except (ValueError,IndexError): return False
    if not (1<=r<_N and 1<=s<_N): return False
    e=int.from_bytes(msg if prehashed else hashlib.sha256(msg).digest(),'big')
    w=pow(s,_N-2,_N); u1=e*w%_N; u2=r*w%_N
    G=(_G[0],_G[1],1); Q=(x,y,1); GQ=_jadd(G,Q); R=(0,1,0)
    for i in range(255,-1,-1):                      # Shamir's trick
        R=_jdbl(R); b1=(u1>>i)&1; b2=(u2>>i)&1
        if b1 and b2: R=_jadd(R,GQ)
        elif b1: R=_jadd(R,G)
        elif b2: R=_jadd(R,Q)
    A=_jaff(R)
    return A is not None and A[0]%_N==r
