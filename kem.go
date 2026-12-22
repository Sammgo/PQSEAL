package main

import "crypto/rand"

// IND-CCA KEM via Fujisaki-Okamoto transform.
//
// KEMEncaps: picks random m, derives coins G(m), encrypts deterministically,
//
//	returns ss = H(ct).
//
// KEMDecaps: decrypts ct → m', re-encrypts with G(m'), compares in constant
//
//	time. Match → H(ct); mismatch → K(sk, ct) (implicit rejection).

type KEMEncapsulationKey struct {
	PKE *PublicKey
}

// KEMDecapsulationKey bundles the PKE secret key with its cached serialization
// (used by HashK for implicit rejection without repeating serialization cost).
type KEMDecapsulationKey struct {
	PKE     *SecretKey
	SKBytes []byte
}

// KEMCiphertext wraps the PKE ciphertext with its cached serialization.
type KEMCiphertext struct {
	Inner *Ciphertext
	Bytes []byte
}

type KEM struct {
	fo *FOTransform
}

func NewKEM(fo *FOTransform) *KEM { return &KEM{fo: fo} }

func (kem *KEM) KEMKeyGen() (*KEMEncapsulationKey, *KEMDecapsulationKey, error) {
	pk, sk, err := kem.fo.GetPKE().KeyGen()
	if err != nil {
		return nil, nil, err
	}
	ek := &KEMEncapsulationKey{PKE: pk}
	dk := &KEMDecapsulationKey{PKE: sk, SKBytes: SerializeSecretKey(sk)}
	return ek, dk, nil
}

// KEMEncaps encapsulates a fresh shared secret for ek.
//
//	m    ← random(32)
//	seed = G(m)
//	ct   = DeterministicEncrypt(ek, m, seed)
//	ss   = H(serialise(ct))
func (kem *KEM) KEMEncaps(ek *KEMEncapsulationKey) ([SharedSecretSize]byte, *KEMCiphertext, error) {
	m := make([]byte, SharedSecretSize)
	if _, err := rand.Read(m); err != nil {
		return [SharedSecretSize]byte{}, nil, err
	}
	seed := HashG(m)
	ct, err := kem.fo.DeterministicEncrypt(ek.PKE, m, seed)
	if err != nil {
		return [SharedSecretSize]byte{}, nil, err
	}
	ctBytes := SerializeCiphertext(ct)
	ss := HashH(ctBytes)
	return ss, &KEMCiphertext{Inner: ct, Bytes: ctBytes}, nil
}

// KEMDecaps recovers the shared secret or returns an implicit-rejection value.
//
//	m'    = PKE.Decrypt(dk, ct)
//	seed' = G(m')
//	ct'   = DeterministicEncrypt(ek, m', seed')
//	match → H(ct) ; mismatch → K(sk, ct)
func (kem *KEM) KEMDecaps(ek *KEMEncapsulationKey, dk *KEMDecapsulationKey, kemCT *KEMCiphertext) [SharedSecretSize]byte {
	ct := kemCT.Inner
	mPrime, err := kem.fo.GetPKE().Decrypt(dk.PKE, ct)
	if err != nil {
		return HashK(dk.SKBytes, kemCT.Bytes)
	}
	seedPrime := HashG(mPrime)
	ctPrime, err := kem.fo.DeterministicEncrypt(ek.PKE, mPrime, seedPrime)
	if err != nil {
		return HashK(dk.SKBytes, kemCT.Bytes)
	}
	if CiphertextEqual(ct, ctPrime) {
		return HashH(kemCT.Bytes)
	}
	return HashK(dk.SKBytes, kemCT.Bytes)
}
