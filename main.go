package main

/*
Mathematical constraints and reason for

1. NTT Readiness (Q ≡ 1 mod 2N):
   The modulus Q=65537 and N=256/512 are chosen specifically for the
   Number Theoretic Transform. For a radix-2 NTT to exist, the ring must
   contain the 2N-th roots of unity. 65537 is a Fermat Prime that
   satisfies this for all N up to 32768.

2. Plaintext Modulus (P=256):
   P=256 so that each coefficient in the plaintext polynomial
   represents exactly one byte (8 bits). This simplifies the encoding/decoding
   logic while maximising the data density per ciphertext.

3. Module Rank (k):
   Security is scaled by the Module Rank rather than just N.
   - Rank 2: Standard security (approx. 128-bit)
   - Rank 3: High security (approx. 192-bit)
   - Rank 4: Ultra security (approx. 256-bit)
   This allows us to maintain a fixed N=256 (optimising NTT performance)
   while increasing the lattice dimension.
*/

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"os"

	"github.com/tuneinsight/lattigo/v5/ring"
)

// Helper function to create a new *ring.Poly pointer
func newPoly(r *ring.Ring) *ring.Poly {
	p := r.NewPoly()
	return &p
}

// Core PKE Interface

// PKEScheme defines the interface for Lindner-Peikert PKE variants
type PKEScheme interface {
	KeyGen() (*PublicKey, *SecretKey, error)
	Encrypt(pk *PublicKey, msg []byte) (*Ciphertext, error)
	Decrypt(sk *SecretKey, ct *Ciphertext) ([]byte, error)
	GetParameters() Parameters
}

// Parameters holds cryptographic parameters
type Parameters struct {
	N            int     `json:"n"`
	Q            uint64  `json:"q"`
	P            uint64  `json:"p"`
	Sigma        float64 `json:"sigma"`
	ModuleRank   int     `json:"module_rank"`
	UseRingLWR   bool    `json:"use_ring_lwr"`
	RoundingBits int     `json:"rounding_bits"`
}

// PublicKey represents a public key
type PublicKey struct {
	A      []*ring.Poly
	B      []*ring.Poly
	Params Parameters
	Ring   *ring.Ring
}

// SecretKey represents a secret key
type SecretKey struct {
	S      []*ring.Poly
	Params Parameters
	Ring   *ring.Ring
}

// Ciphertext represents an encrypted message
type Ciphertext struct {
	C0     []*ring.Poly
	C1     []*ring.Poly
	Params Parameters
}

// Module-LWE Implementation

type ModuleLWEScheme struct {
	params Parameters
	ring   *ring.Ring
}

// NewModuleLWEScheme creates a new Module-LWE based PKE scheme
func NewModuleLWEScheme(params Parameters) (*ModuleLWEScheme, error) {
	params.UseRingLWR = false
	r, err := ring.NewRing(params.N, []uint64{params.Q})
	if err != nil {
		return nil, err
	}

	return &ModuleLWEScheme{
		params: params,
		ring:   r,
	}, nil
}

func (m *ModuleLWEScheme) KeyGen() (*PublicKey, *SecretKey, error) {
	k := m.params.ModuleRank
	q := m.params.Q
	qBig := big.NewInt(int64(q))

	s := make([]*ring.Poly, k)
	for i := 0; i < k; i++ {
		s[i] = newPoly(m.ring)
		m.sampleTernary(s[i])
	}

	A := make([]*ring.Poly, k*k)
	for i := 0; i < k*k; i++ {
		A[i] = newPoly(m.ring)
		coeffs := A[i].Coeffs[0]
		for j := range coeffs {
			val, err := rand.Int(rand.Reader, qBig)
			if err != nil {
				return nil, nil, err
			}
			coeffs[j] = val.Uint64()
		}
	}

	e := make([]*ring.Poly, k)
	for i := 0; i < k; i++ {
		e[i] = newPoly(m.ring)
		m.sampleGaussian(e[i])
	}

	b := make([]*ring.Poly, k)
	for i := 0; i < k; i++ {
		b[i] = newPoly(m.ring)
		accum := newPoly(m.ring)
		m.ring.MulCoeffsMontgomery(*A[i*k+0], *s[0], *accum)
		for j := 1; j < k; j++ {
			tmp := newPoly(m.ring)
			m.ring.MulCoeffsMontgomery(*A[i*k+j], *s[j], *tmp)
			m.ring.Add(*accum, *tmp, *accum)
		}
		m.ring.Add(*accum, *e[i], *b[i])
	}

	pk := &PublicKey{A: A, B: b, Params: m.params, Ring: m.ring}
	sk := &SecretKey{S: s, Params: m.params, Ring: m.ring}
	return pk, sk, nil
}

func (m *ModuleLWEScheme) Encrypt(pk *PublicKey, msg []byte) (*Ciphertext, error) {
	k := m.params.ModuleRank

	r := make([]*ring.Poly, k)
	for i := 0; i < k; i++ {
		r[i] = newPoly(m.ring)
		m.sampleTernary(r[i])
	}

	e1 := make([]*ring.Poly, k)
	e2 := newPoly(m.ring)
	for i := 0; i < k; i++ {
		e1[i] = newPoly(m.ring)
		m.sampleGaussian(e1[i])
	}
	m.sampleGaussian(e2)

	msgPoly := newPoly(m.ring)
	m.encodeMessage(msg, msgPoly)

	c0 := make([]*ring.Poly, k)
	for i := 0; i < k; i++ {
		c0[i] = newPoly(m.ring)
		accum := newPoly(m.ring)
		m.ring.MulCoeffsMontgomery(*pk.A[0*k+i], *r[0], *accum)
		for j := 1; j < k; j++ {
			tmp := newPoly(m.ring)
			m.ring.MulCoeffsMontgomery(*pk.A[j*k+i], *r[j], *tmp)
			m.ring.Add(*accum, *tmp, *accum)
		}
		m.ring.Add(*accum, *e1[i], *c0[i])
	}

	c1 := make([]*ring.Poly, 1)
	c1[0] = newPoly(m.ring)
	accum := newPoly(m.ring)
	m.ring.MulCoeffsMontgomery(*pk.B[0], *r[0], *accum)
	for i := 1; i < k; i++ {
		tmp := newPoly(m.ring)
		m.ring.MulCoeffsMontgomery(*pk.B[i], *r[i], *tmp)
		m.ring.Add(*accum, *tmp, *accum)
	}
	m.ring.Add(*accum, *e2, *accum)
	m.ring.Add(*accum, *msgPoly, *c1[0])

	return &Ciphertext{C0: c0, C1: c1, Params: m.params}, nil
}

func (m *ModuleLWEScheme) Decrypt(sk *SecretKey, ct *Ciphertext) ([]byte, error) {
	k := m.params.ModuleRank
	accum := newPoly(m.ring)
	m.ring.MulCoeffsMontgomery(*sk.S[0], *ct.C0[0], *accum)
	for i := 1; i < k; i++ {
		tmp := newPoly(m.ring)
		m.ring.MulCoeffsMontgomery(*sk.S[i], *ct.C0[i], *tmp)
		m.ring.Add(*accum, *tmp, *accum)
	}
	mPrime := newPoly(m.ring)
	m.ring.Sub(*ct.C1[0], *accum, *mPrime)
	return m.decodeMessage(mPrime), nil
}

func (m *ModuleLWEScheme) GetParameters() Parameters { return m.params }

// Ring-LWR Implementation

type RingLWRScheme struct {
	params Parameters
	ring   *ring.Ring
}

// NewRingLWRScheme creates a new Ring-LWR based PKE scheme
func NewRingLWRScheme(params Parameters) (*RingLWRScheme, error) {
	params.UseRingLWR = true
	r, err := ring.NewRing(params.N, []uint64{params.Q})
	if err != nil {
		return nil, err
	}
	return &RingLWRScheme{params: params, ring: r}, nil
}

func (r *RingLWRScheme) KeyGen() (*PublicKey, *SecretKey, error) {
	q := r.params.Q
	qBig := big.NewInt(int64(q))

	s := make([]*ring.Poly, 1)
	s[0] = newPoly(r.ring)
	r.sampleTernary(s[0])

	a := make([]*ring.Poly, 1)
	a[0] = newPoly(r.ring)
	coeffs := a[0].Coeffs[0]
	for j := range coeffs {
		val, err := rand.Int(rand.Reader, qBig)
		if err != nil {
			return nil, nil, err
		}
		coeffs[j] = val.Uint64()
	}

	b := make([]*ring.Poly, 1)
	b[0] = newPoly(r.ring)
	r.ring.MulCoeffsMontgomery(*a[0], *s[0], *b[0])
	r.roundPoly(b[0], r.params.RoundingBits)

	pk := &PublicKey{A: a, B: b, Params: r.params, Ring: r.ring}
	sk := &SecretKey{S: s, Params: r.params, Ring: r.ring}
	return pk, sk, nil
}

func (r *RingLWRScheme) Encrypt(pk *PublicKey, msg []byte) (*Ciphertext, error) {
	rPoly := newPoly(r.ring)
	r.sampleTernary(rPoly)

	msgPoly := newPoly(r.ring)
	r.encodeMessage(msg, msgPoly)

	c0 := make([]*ring.Poly, 1)
	c0[0] = newPoly(r.ring)
	r.ring.MulCoeffsMontgomery(*pk.A[0], *rPoly, *c0[0])
	r.roundPoly(c0[0], r.params.RoundingBits)

	c1 := make([]*ring.Poly, 1)
	c1[0] = newPoly(r.ring)
	r.ring.MulCoeffsMontgomery(*pk.B[0], *rPoly, *c1[0])
	r.roundPoly(c1[0], r.params.RoundingBits)
	r.ring.Add(*c1[0], *msgPoly, *c1[0])

	return &Ciphertext{C0: c0, C1: c1, Params: r.params}, nil
}

func (r *RingLWRScheme) Decrypt(sk *SecretKey, ct *Ciphertext) ([]byte, error) {
	sTc0 := newPoly(r.ring)
	r.ring.MulCoeffsMontgomery(*sk.S[0], *ct.C0[0], *sTc0)
	mPrime := newPoly(r.ring)
	r.ring.Sub(*ct.C1[0], *sTc0, *mPrime)
	return r.decodeMessage(mPrime), nil
}

func (r *RingLWRScheme) GetParameters() Parameters { return r.params }

// Sampling helpers

func (m *ModuleLWEScheme) randomFloatPair() (float64, float64) {
	randBytes1 := make([]byte, 8)
	randBytes2 := make([]byte, 8)
	rand.Read(randBytes1)
	rand.Read(randBytes2)
	maxUint64Float := float64(^uint64(0))
	u1 := float64(new(big.Int).SetBytes(randBytes1).Uint64()) / maxUint64Float
	u2 := float64(new(big.Int).SetBytes(randBytes2).Uint64()) / maxUint64Float
	if u1 == 0.0 {
		u1 = 1e-18
	}
	if u2 == 0.0 {
		u2 = 1e-18
	}
	return u1, u2
}

func (m *ModuleLWEScheme) modQ(x int64) uint64 {
	q := int64(m.params.Q)
	result := x % q
	if result < 0 {
		result += q
	}
	return uint64(result)
}

func (m *ModuleLWEScheme) sampleTernary(poly *ring.Poly) {
	coeffs := poly.Coeffs[0]
	q := m.params.Q
	for i := range coeffs {
		val, _ := rand.Int(rand.Reader, big.NewInt(3))
		switch val.Uint64() {
		case 0:
			coeffs[i] = 0
		case 1:
			coeffs[i] = 1
		case 2:
			coeffs[i] = q - 1
		}
	}
}

func (m *ModuleLWEScheme) sampleGaussian(poly *ring.Poly) {
	coeffs := poly.Coeffs[0]
	sigma := m.params.Sigma
	for i := 0; i < len(coeffs); i += 2 {
		u1, u2 := m.randomFloatPair()
		z0 := sigma * math.Sqrt(-2.0*math.Log(u1)) * math.Cos(2.0*math.Pi*u2)
		z1 := sigma * math.Sqrt(-2.0*math.Log(u1)) * math.Sin(2.0*math.Pi*u2)
		coeffs[i] = m.modQ(int64(math.Round(z0)))
		if i+1 < len(coeffs) {
			coeffs[i+1] = m.modQ(int64(math.Round(z1)))
		}
	}
}

func (r *RingLWRScheme) sampleTernary(poly *ring.Poly) {
	coeffs := poly.Coeffs[0]
	q := r.params.Q
	for i := range coeffs {
		val, _ := rand.Int(rand.Reader, big.NewInt(3))
		switch val.Uint64() {
		case 0:
			coeffs[i] = 0
		case 1:
			coeffs[i] = 1
		case 2:
			coeffs[i] = q - 1
		}
	}
}

// Encoding/Decoding

func (m *ModuleLWEScheme) encodeMessage(msg []byte, poly *ring.Poly) {
	delta := m.params.Q / m.params.P
	coeffs := poly.Coeffs[0]
	for i := range coeffs {
		coeffs[i] = 0
	}
	maxLen := min(len(msg), m.params.N-1)
	coeffs[0] = uint64(maxLen) * delta
	for i := 0; i < maxLen; i++ {
		coeffs[i+1] = uint64(msg[i]) * delta
	}
}

func (m *ModuleLWEScheme) decodeMessage(poly *ring.Poly) []byte {
	delta := m.params.Q / m.params.P
	coeffs := poly.Coeffs[0]
	lengthScaled := (coeffs[0] + delta/2) / delta
	length := int(lengthScaled % m.params.P)
	if length < 0 || length > m.params.N-1 {
		length = 0
	}
	msg := make([]byte, length)
	for i := 0; i < length; i++ {
		coeff := coeffs[i+1]
		scaled := (coeff + delta/2) / delta
		msg[i] = byte(scaled % m.params.P)
	}
	return msg
}

func (r *RingLWRScheme) encodeMessage(msg []byte, poly *ring.Poly) {
	m := &ModuleLWEScheme{params: r.params, ring: r.ring}
	m.encodeMessage(msg, poly)
}

func (r *RingLWRScheme) decodeMessage(poly *ring.Poly) []byte {
	m := &ModuleLWEScheme{params: r.params, ring: r.ring}
	return m.decodeMessage(poly)
}

func (r *RingLWRScheme) roundPoly(poly *ring.Poly, bits int) {
	divisor := uint64(1 << bits)
	coeffs := poly.Coeffs[0]
	for i := range coeffs {
		coeffs[i] = (coeffs[i] + (divisor / 2)) / divisor
		coeffs[i] = coeffs[i] * divisor
	}
}

// Factory

func NewPKEScheme(params Parameters) (PKEScheme, error) {
	if params.UseRingLWR {
		return NewRingLWRScheme(params)
	}
	return NewModuleLWEScheme(params)
}

// Parameter sets

func DefaultParameters() Parameters {
	return Parameters{
		N: 256, Q: 65537, P: 256, Sigma: 0.5,
		ModuleRank: 2, UseRingLWR: false, RoundingBits: 10,
	}
}

func SecurityParameters128() Parameters {
	return Parameters{
		N: 256, Q: 65537, P: 256, Sigma: 0.5,
		ModuleRank: 2, UseRingLWR: false, RoundingBits: 0,
	}
}

func SecurityParameters192() Parameters {
	return Parameters{
		N: 256, Q: 65537, P: 256, Sigma: 0.5,
		ModuleRank: 3, UseRingLWR: false, RoundingBits: 0,
	}
}

func SecurityParameters256() Parameters {
	return Parameters{
		N: 512, Q: 65537, P: 256, Sigma: 0.5,
		ModuleRank: 4, UseRingLWR: false, RoundingBits: 0,
	}
}

func main() {
	if err := RunTUI(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}
