package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"math"
	"math/big"

	"github.com/tuneinsight/lattigo/v5/ring"
)

// ringPoly is used so that fo.go and kem.go can reference
type ringPoly = ring.Poly

// Fujisaki-Okamoto (FO) transformation layer:
//
// Converts IND-CPA ModuleLWEScheme into IND-CCA secure scheme via:
//  1. Derandomisation: encryption coins derived from message through G (RO).
//  2. Re-encryption verification: decryption re-encrypts recovered plaintext
//     and compares ciphertexts. Mismatches trigger implicit rejection.
//
// Hash oracles:
//
//	G(m)      = SHA-256(0x01 || m)              → 32-byte seed for coin expansion
//	H(ct)     = SHA-256(0x02 || serialise(ct))  → 32-byte shared secret
//	K(sk, ct) = SHA-256(0x03 || sk || ct)       → 32-byte implicit-rejection key

const (
	SharedSecretSize = 32
	tagG             = byte(0x01)
	tagH             = byte(0x02)
	tagK             = byte(0x03)
)

// CoinStream expands a 32-byte seed into an unlimited byte stream using
// SHA-256 in counter mode. Same seed always produces the same ciphertext.
type CoinStream struct {
	seed    [32]byte
	counter uint32
	buf     [32]byte
	pos     int
}

func NewCoinStream(seed [32]byte) *CoinStream {
	return &CoinStream{seed: seed, counter: 0, pos: 32}
}

func (cs *CoinStream) Read(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		if cs.pos >= 32 {
			h := sha256.New()
			h.Write(cs.seed[:])
			cBytes := [4]byte{
				byte(cs.counter >> 24),
				byte(cs.counter >> 16),
				byte(cs.counter >> 8),
				byte(cs.counter),
			}
			h.Write(cBytes[:])
			copy(cs.buf[:], h.Sum(nil))
			cs.counter++
			cs.pos = 0
		}
		n := copy(p[written:], cs.buf[cs.pos:])
		cs.pos += n
		written += n
	}
	return written, nil
}

// Deterministic sampling from CoinStream

func sampleTernaryCoin(cs *CoinStream, q uint64) uint64 {
	var buf [1]byte
	for {
		cs.Read(buf[:])
		if buf[0] < 255 {
			switch buf[0] % 3 {
			case 0:
				return 0
			case 1:
				return 1
			default:
				return q - 1
			}
		}
	}
}

func sampleGaussianCoin(cs *CoinStream, sigma float64, q uint64) (uint64, uint64) {
	var buf [16]byte
	cs.Read(buf[:])
	maxF := float64(^uint64(0))
	u1 := float64(new(big.Int).SetBytes(buf[0:8]).Uint64()) / maxF
	u2 := float64(new(big.Int).SetBytes(buf[8:16]).Uint64()) / maxF
	if u1 == 0 {
		u1 = 1e-18
	}
	if u2 == 0 {
		u2 = 1e-18
	}
	z0 := sigma * math.Sqrt(-2.0*math.Log(u1)) * math.Cos(2.0*math.Pi*u2)
	z1 := sigma * math.Sqrt(-2.0*math.Log(u1)) * math.Sin(2.0*math.Pi*u2)
	return modQsigned(int64(math.Round(z0)), q),
		modQsigned(int64(math.Round(z1)), q)
}

func modQsigned(x int64, q uint64) uint64 {
	qq := int64(q)
	r := x % qq
	if r < 0 {
		r += qq
	}
	return uint64(r)
}

// FOTransform wraps an IND-CPA PKE scheme and provides derandomised encrypt
// and re-encryption verification for the FO transform.
type FOTransform struct {
	pke PKEScheme
}

func NewFOTransform(pke PKEScheme) *FOTransform { return &FOTransform{pke: pke} }
func (fo *FOTransform) GetPKE() PKEScheme       { return fo.pke }

// Hash oracles

func HashG(m []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{tagG})
	h.Write(m)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func HashH(ctBytes []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{tagH})
	h.Write(ctBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func HashK(skBytes, ctBytes []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{tagK})
	h.Write(skBytes)
	h.Write(ctBytes)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Serialisation

func SerializeCiphertext(ct *Ciphertext) []byte {
	n := ct.Params.N
	totalPolys := len(ct.C0) + len(ct.C1)
	buf := make([]byte, 8+totalPolys*n*8)
	putU32LE(buf[0:4], uint32(len(ct.C0)))
	putU32LE(buf[4:8], uint32(len(ct.C1)))
	offset := 8
	for _, poly := range ct.C0 {
		offset = writePolyCoeffs(buf, offset, poly.Coeffs[0])
	}
	for _, poly := range ct.C1 {
		offset = writePolyCoeffs(buf, offset, poly.Coeffs[0])
	}
	return buf
}

func SerializeSecretKey(sk *SecretKey) []byte {
	n := sk.Params.N
	buf := make([]byte, 4+len(sk.S)*n*8)
	putU32LE(buf[0:4], uint32(len(sk.S)))
	offset := 4
	for _, poly := range sk.S {
		offset = writePolyCoeffs(buf, offset, poly.Coeffs[0])
	}
	return buf
}

func writePolyCoeffs(buf []byte, offset int, coeffs []uint64) int {
	for _, c := range coeffs {
		putU64LE(buf[offset:offset+8], c)
		offset += 8
	}
	return offset
}

func putU32LE(b []byte, v uint32) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
}

func putU64LE(b []byte, v uint64) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
	b[4] = byte(v >> 32)
	b[5] = byte(v >> 40)
	b[6] = byte(v >> 48)
	b[7] = byte(v >> 56)
}

// DeterministicEncrypt performs FO-derandomised encryption.
// seed = G(m). Output is fully determined by (pk, seed, msg).
func (fo *FOTransform) DeterministicEncrypt(pk *PublicKey, msg []byte, seed [32]byte) (*Ciphertext, error) {
	switch s := fo.pke.(type) {
	case *ModuleLWEScheme:
		return deterministicEncryptModuleLWE(s, pk, msg, seed)
	case *RingLWRScheme:
		return deterministicEncryptRingLWR(s, pk, msg, seed)
	default:
		return fo.pke.Encrypt(pk, msg)
	}
}

func deterministicEncryptModuleLWE(m *ModuleLWEScheme, pk *PublicKey, msg []byte, seed [32]byte) (*Ciphertext, error) {
	k := m.params.ModuleRank
	q := m.params.Q
	cs := NewCoinStream(seed)

	r := make([]*ringPoly, k)
	for i := 0; i < k; i++ {
		r[i] = newPoly(m.ring)
		for j := range r[i].Coeffs[0] {
			r[i].Coeffs[0][j] = sampleTernaryCoin(cs, q)
		}
	}

	e1 := make([]*ringPoly, k)
	for i := 0; i < k; i++ {
		e1[i] = newPoly(m.ring)
		coeffs := e1[i].Coeffs[0]
		for j := 0; j < len(coeffs); j += 2 {
			z0, z1 := sampleGaussianCoin(cs, m.params.Sigma, q)
			coeffs[j] = z0
			if j+1 < len(coeffs) {
				coeffs[j+1] = z1
			}
		}
	}

	e2 := newPoly(m.ring)
	{
		coeffs := e2.Coeffs[0]
		for j := 0; j < len(coeffs); j += 2 {
			z0, z1 := sampleGaussianCoin(cs, m.params.Sigma, q)
			coeffs[j] = z0
			if j+1 < len(coeffs) {
				coeffs[j+1] = z1
			}
		}
	}

	msgPoly := newPoly(m.ring)
	m.encodeMessage(msg, msgPoly)

	c0 := make([]*ringPoly, k)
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

	c1 := make([]*ringPoly, 1)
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

func deterministicEncryptRingLWR(r *RingLWRScheme, pk *PublicKey, msg []byte, seed [32]byte) (*Ciphertext, error) {
	q := r.params.Q
	cs := NewCoinStream(seed)

	rPoly := newPoly(r.ring)
	for j := range rPoly.Coeffs[0] {
		rPoly.Coeffs[0][j] = sampleTernaryCoin(cs, q)
	}

	msgPoly := newPoly(r.ring)
	r.encodeMessage(msg, msgPoly)

	c0 := make([]*ringPoly, 1)
	c0[0] = newPoly(r.ring)
	r.ring.MulCoeffsMontgomery(*pk.A[0], *rPoly, *c0[0])
	r.roundPoly(c0[0], r.params.RoundingBits)

	c1 := make([]*ringPoly, 1)
	c1[0] = newPoly(r.ring)
	r.ring.MulCoeffsMontgomery(*pk.B[0], *rPoly, *c1[0])
	r.roundPoly(c1[0], r.params.RoundingBits)
	r.ring.Add(*c1[0], *msgPoly, *c1[0])

	return &Ciphertext{C0: c0, C1: c1, Params: r.params}, nil
}

// CiphertextEqual compares two ciphertexts in constant time.
// Must be constant-time to prevent timing oracles against implicit rejection.
func CiphertextEqual(ct1, ct2 *Ciphertext) bool {
	b1 := SerializeCiphertext(ct1)
	b2 := SerializeCiphertext(ct2)
	return subtle.ConstantTimeCompare(b1, b2) == 1
}
