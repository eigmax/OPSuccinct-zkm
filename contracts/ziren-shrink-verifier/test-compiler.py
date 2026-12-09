#!/usr/bin/env python3
"""Independent field/automaton checks and Poseidon kernel regression vectors.

Vector artifacts go to the external fixture, never into tracked source files.
"""
import importlib.util
import json
import random
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location('compiler',Path(__file__).with_name('compile-machine.py'))
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
P=m.P
D=m.D;BITS=m.SKIP_BITS
class E:
    """KoalaBear quintic extension F[X]/(X^5+X^2-1), low coefficient first."""
    def __init__(self,x):self.v=tuple(v%P for v in x) if isinstance(x,tuple) else (x%P,)+(0,)*(D-1)
    def __add__(self,b):
        b=b if isinstance(b,E) else E(b)
        return E(tuple(a+y for a,y in zip(self.v,b.v)))
    __radd__=__add__
    def __neg__(self):return E(tuple(-x for x in self.v))
    def __sub__(self,b):return self+-as_e(b)
    def __rsub__(self,b):return as_e(b)+-self
    def __mul__(self,b):
        b=as_e(b);out=[0]*(2*D-1)
        for i,a in enumerate(self.v):
            for j,y in enumerate(b.v):out[i+j]+=a*y
        # X^k = X^(k-5) - X^(k-3)
        for k in range(2*D-2,D-1,-1):out[k-5]+=out[k];out[k-3]-=out[k]
        return E(tuple(out[:D]))
    __rmul__=__mul__
    def __eq__(self,b):return self.v==as_e(b).v

def as_e(x):return x if isinstance(x,E) else E(x)
class Numeric:
    def ref(self,x):return as_e(x)

def eq_bits(point,value):
    # eq(point, big-endian bits of value); zero when value does not fit.
    if value>>len(point):return E(0)
    out=E(1)
    for i,x in enumerate(point):out=out*(x if value>>(len(point)-1-i)&1 else 1-x)
    return out

def skip_lagrange(r0):
    # Lagrange basis of the order-16 skip domain by its defining quotient form
    # (base-field denominators); independent of m.lagrange's product form.
    points=[pow(m.OMEGA,b,P) for b in range(m.SKIP)];out=[]
    for b,w in enumerate(points):
        num=E(1);den=1
        for a,u in enumerate(points):
            if a!=b:num=num*(r0-u);den=den*(w-u)%P
        out.append(num*pow(den,-1,P))
    assert sum(out,E(0))==1
    return out

def reference(start,end,zrow,zindex,r0):
    # Brute force over the rows of the column: the low four row bits meet the
    # skip challenge through the Lagrange basis, the rest through eq.
    basis=skip_lagrange(r0);total=E(0)
    for r in range(end-start):
        total+=basis[r%m.SKIP]*eq_bits(zrow[:-BITS],r>>BITS)*eq_bits(zindex,start+r)
    return total

def random_e(rng):return E(tuple(rng.randrange(P) for _ in range(D)))
def skip_point(rng,high):
    # A skip row point: its last four coordinates all equal the skip challenge.
    r0=random_e(rng);return high+[r0]*BITS,r0

class CompilerTests(unittest.TestCase):
    def check(self,lo,hi,row,ix,r0):
        c=Numeric()
        self.assertEqual(m.branching(c,lo,hi,row,ix,m.lagrange(c,r0)),reference(lo,hi,row,ix,r0))
    def test_field_basis(self):
        x=E((0,1,0,0,0));x5=x*x*x*x*x
        self.assertEqual(x5,1-x*x)
        rng=random.Random(5);a,b,d=(random_e(rng) for _ in range(3))
        self.assertEqual((a*b)*d,a*(b*d));self.assertEqual(a*(b+d),a*b+a*d)
    def test_lagrange_matches_quotient_form(self):
        rng=random.Random(77)
        for _ in range(4):
            r0=random_e(rng);self.assertEqual(m.lagrange(Numeric(),r0),skip_lagrange(r0))
        for b in range(m.SKIP):
            self.assertEqual(m.lagrange(Numeric(),E(pow(m.OMEGA,b,P))),[E(int(a==b)) for a in range(m.SKIP)])
    def test_aligned_identity_at_extension_points(self):
        rng=random.Random(2981)
        for _ in range(48):
            nr=rng.randrange(BITS,BITS+5);ni=rng.randrange(nr,nr+4);k=rng.randrange(nr+1)
            lo=rng.randrange(1<<(ni-k))<<k
            row,r0=skip_point(rng,[random_e(rng) for _ in range(nr-BITS)])
            self.check(lo,lo+(1<<k),row,[random_e(rng) for _ in range(ni)],r0)
    def test_fallback_and_boundary_points(self):
        rng=random.Random(233)
        for nr in (BITS,BITS+1,BITS+3):
            for lo,hi in [(0,1),(1,2),(1,5),(3,8),(8,16),(7,31),(5,37),(16,48),(17,100),(0,127),(40,128)]:
                for _ in range(2):
                    row,r0=skip_point(rng,[E(rng.randrange(2)) for _ in range(nr-BITS)])
                    self.check(lo,hi,row,[E(rng.randrange(2)) for _ in range(7)],r0)
                row,r0=skip_point(rng,[random_e(rng) for _ in range(nr-BITS)])
                self.check(lo,hi,row,[random_e(rng) for _ in range(7)],r0)
    def test_scalar_instruction_selection(self):
        c=m.Compiler();f=c.field({'f':0});e=c.ext([{'f':i} for i in range(D)])
        a=f*9;b=e*a;d=e*e
        self.assertEqual([x[0] for x in c.ops],[22,23,6])
        self.assertIn(a.i,c.base);self.assertNotIn(b.i,c.base);self.assertNotIn(d.i,c.base)

def vectors(fixture):
    meta=json.loads((fixture/'machine/machine.json').read_text())
    rng=random.Random(13121);out=[]
    for length in (0,1,7,8,9,16,49,223,224):
        values=[rng.randrange(P) for _ in range(length)]
        answer=m.poseidon(Numeric(),[E(v) for v in values],meta['poseidon_constants'])
        out.append({'input':values,'digest':[x.v[0] for x in answer]})
    (fixture/'compiled/poseidon-vectors.json').write_text(json.dumps(out))
    (fixture/'compiled/poseidon-constants.bin').write_bytes(b''.join(int(v).to_bytes(4,'big') for row in meta['poseidon_constants'][:28] for v in row))

if __name__=='__main__':
    if len(sys.argv)==2:
        vectors(Path(sys.argv.pop()).resolve())
    unittest.main()
